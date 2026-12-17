//! Shared Quasar fencing and generation certification authority.
//!
//! Guarantees:
//! - Strictly monotonic fencing rounds: attaching at `round + 1` fences every
//!   prior writer (`round <= previous`) before guest execution begins.
//! - Strictly one winner on racing restores attempting the same target round.
//! - Stale credential epochs are rejected even before round election.
//! - Generation certification is strictly monotonic, lineage-checked against
//!   the prior certified manifest, and immune to out-of-order head updates.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::s3::S3ChunkStore;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuspendKind {
    DiskOnly,
    FullSuspend,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FencingToken {
    pub owner: String,
    pub workload_id: String,
    pub round: u64,
    pub holder_id: String,
    pub lease_id: String,
    pub credential_epoch: u64,
    pub acquired_at_unix: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertifiedGeneration {
    pub owner: String,
    pub workload_id: String,
    pub generation: u64,
    pub round: u64,
    pub manifest_digest: String,
    pub parent_manifest_digest: Option<String>,
    pub disk_root: String,
    pub kind: SuspendKind,
    pub holder_id: String,
    pub credential_epoch: u64,
    pub certified_at_unix: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct AuthorityHead {
    highest_round: u64,
    highest_credential_epoch: u64,
    latest_generation: u64,
    latest_certified: Option<CertifiedGeneration>,
}

pub trait QuasarAuthority: Send + Sync {
    /// Return the latest certified generation for `(owner, workload_id)`, if any.
    fn head(&self, owner: &str, workload_id: &str) -> Result<Option<CertifiedGeneration>>;

    /// Return the highest claimed fencing round for `(owner, workload_id)` (0 if none).
    fn current_round(&self, owner: &str, workload_id: &str) -> Result<u64>;

    /// Atomically claim `target_round` (must exceed current round) to fence prior writers.
    fn acquire_round(
        &self,
        owner: &str,
        workload_id: &str,
        target_round: u64,
        holder_id: &str,
        credential_epoch: u64,
    ) -> Result<FencingToken>;

    /// Verify that `token` has not been fenced by a higher round or newer credential epoch.
    fn verify_fencing(&self, token: &FencingToken) -> Result<()>;

    /// Certify a newly published sealed manifest generation under `token`.
    fn certify_generation(
        &self,
        token: &FencingToken,
        cert: CertifiedGeneration,
    ) -> Result<CertifiedGeneration>;
}

pub fn validate_id_segment(label: &str, value: &str) -> Result<()> {
    anyhow::ensure!(
        !value.is_empty()
            && value.len() <= 128
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
        "invalid {label}: must be 1..=128 ASCII [A-Za-z0-9._-]"
    );
    anyhow::ensure!(
        value != "." && value != ".." && !value.contains(".."),
        "invalid {label}: path traversal not allowed"
    );
    Ok(())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn new_lease_id(owner: &str, workload_id: &str, round: u64, holder_id: &str) -> String {
    let mut h = blake3::Hasher::new();
    h.update(owner.as_bytes());
    h.update(b":");
    h.update(workload_id.as_bytes());
    h.update(&round.to_le_bytes());
    h.update(holder_id.as_bytes());
    let mut rnd = [0u8; 16];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut rnd);
    h.update(&rnd);
    h.finalize().to_hex()[..32].to_string()
}

/// Native S3 conditional-write Quasar authority using `If-None-Match: *`
/// immutable round and generation records.
#[derive(Clone)]
pub struct S3QuasarAuthority {
    s3: S3ChunkStore,
}

impl S3QuasarAuthority {
    pub fn new(s3: S3ChunkStore) -> Self {
        Self { s3 }
    }

    fn base_key(owner: &str, workload_id: &str) -> String {
        format!("quasar/{owner}/{workload_id}")
    }

    fn head_key(owner: &str, workload_id: &str) -> String {
        format!("{}/head.json", Self::base_key(owner, workload_id))
    }

    fn round_key(owner: &str, workload_id: &str, round: u64) -> String {
        format!(
            "{}/rounds/{round:020}.json",
            Self::base_key(owner, workload_id)
        )
    }

    fn gen_key(owner: &str, workload_id: &str, generation: u64) -> String {
        format!(
            "{}/gens/{generation:020}.json",
            Self::base_key(owner, workload_id)
        )
    }

    /// Delete test/scratch Quasar state for cleanup in live tests.
    pub fn cleanup_records(&self, owner: &str, workload_id: &str, max_round: u64, max_gen: u64) {
        for r in 1..=max_round {
            let _ = self
                .s3
                .delete_object(&Self::round_key(owner, workload_id, r));
        }
        for g in 1..=max_gen {
            let _ = self.s3.delete_object(&Self::gen_key(owner, workload_id, g));
        }
        let _ = self.s3.delete_object(&Self::head_key(owner, workload_id));
    }

    /// Reconstruct authoritative state from `head.json` PLUS forward-scan of
    /// immutable `rounds/` and `gens/` objects so out-of-order or failed
    /// `head.json` updates can never roll back fencing or certified generations.
    fn resolve_state(&self, owner: &str, workload_id: &str) -> Result<AuthorityHead> {
        validate_id_segment("owner", owner)?;
        validate_id_segment("workload_id", workload_id)?;

        let mut state = match self.s3.get_object(&Self::head_key(owner, workload_id))? {
            Some(bytes) => serde_json::from_slice::<AuthorityHead>(&bytes)
                .context("corrupt Quasar head record")?,
            None => AuthorityHead::default(),
        };

        // Advance past any immutable round claims newer than head.json.
        loop {
            let next_round = state.highest_round + 1;
            match self
                .s3
                .get_object(&Self::round_key(owner, workload_id, next_round))?
            {
                Some(bytes) => {
                    let tok: FencingToken = serde_json::from_slice(&bytes)
                        .with_context(|| format!("corrupt Quasar round {next_round}"))?;
                    state.highest_round = next_round;
                    state.highest_credential_epoch =
                        state.highest_credential_epoch.max(tok.credential_epoch);
                }
                None => break,
            }
        }

        // Advance past any immutable certified generations newer than head.json.
        loop {
            let next_gen = state.latest_generation + 1;
            match self
                .s3
                .get_object(&Self::gen_key(owner, workload_id, next_gen))?
            {
                Some(bytes) => {
                    let cert: CertifiedGeneration = serde_json::from_slice(&bytes)
                        .with_context(|| format!("corrupt Quasar generation {next_gen}"))?;
                    state.latest_generation = next_gen;
                    state.highest_round = state.highest_round.max(cert.round);
                    state.highest_credential_epoch =
                        state.highest_credential_epoch.max(cert.credential_epoch);
                    state.latest_certified = Some(cert);
                }
                None => break,
            }
        }

        Ok(state)
    }

    fn write_head_hint(&self, owner: &str, workload_id: &str, state: &AuthorityHead) {
        if let Ok(bytes) = serde_json::to_vec(state) {
            let _ = self
                .s3
                .put_object(&Self::head_key(owner, workload_id), &bytes);
        }
    }
}

impl QuasarAuthority for S3QuasarAuthority {
    fn head(&self, owner: &str, workload_id: &str) -> Result<Option<CertifiedGeneration>> {
        Ok(self.resolve_state(owner, workload_id)?.latest_certified)
    }

    fn current_round(&self, owner: &str, workload_id: &str) -> Result<u64> {
        Ok(self.resolve_state(owner, workload_id)?.highest_round)
    }

    fn acquire_round(
        &self,
        owner: &str,
        workload_id: &str,
        target_round: u64,
        holder_id: &str,
        credential_epoch: u64,
    ) -> Result<FencingToken> {
        validate_id_segment("owner", owner)?;
        validate_id_segment("workload_id", workload_id)?;
        validate_id_segment("holder_id", holder_id)?;
        anyhow::ensure!(target_round >= 1, "fencing round must be >= 1");

        let mut state = self.resolve_state(owner, workload_id)?;
        anyhow::ensure!(
            credential_epoch >= state.highest_credential_epoch,
            "stale credential epoch {credential_epoch} < {}",
            state.highest_credential_epoch
        );
        anyhow::ensure!(
            target_round == state.highest_round + 1,
            "fencing round {target_round} is not next sequential round (expected {})",
            state.highest_round + 1
        );

        let token = FencingToken {
            owner: owner.to_string(),
            workload_id: workload_id.to_string(),
            round: target_round,
            holder_id: holder_id.to_string(),
            lease_id: new_lease_id(owner, workload_id, target_round, holder_id),
            credential_epoch,
            acquired_at_unix: unix_now(),
        };
        let bytes = serde_json::to_vec(&token)?;

        // Single-winner atomic claim via S3 If-None-Match: *.
        let won = self
            .s3
            .put_object_if_absent(&Self::round_key(owner, workload_id, target_round), &bytes)?;
        if !won {
            bail!(
                "fencing round {target_round} already claimed for {owner}/{workload_id} (racing restore lost)"
            );
        }

        // Verify no contender already advanced to target_round + 1.
        if self
            .s3
            .get_object(&Self::round_key(owner, workload_id, target_round + 1))?
            .is_some()
        {
            bail!("fenced immediately by higher round {}", target_round + 1);
        }

        state.highest_round = target_round;
        state.highest_credential_epoch = state.highest_credential_epoch.max(credential_epoch);
        self.write_head_hint(owner, workload_id, &state);
        Ok(token)
    }

    fn verify_fencing(&self, token: &FencingToken) -> Result<()> {
        let state = self.resolve_state(&token.owner, &token.workload_id)?;
        anyhow::ensure!(
            token.credential_epoch >= state.highest_credential_epoch,
            "stale credential epoch {} < {}",
            token.credential_epoch,
            state.highest_credential_epoch
        );
        anyhow::ensure!(
            token.round == state.highest_round,
            "writer fenced: token round {} < active round {}",
            token.round,
            state.highest_round
        );
        // Confirm our lease_id actually owns this round record.
        let bytes = self
            .s3
            .get_object(&Self::round_key(
                &token.owner,
                &token.workload_id,
                token.round,
            ))?
            .ok_or_else(|| anyhow::anyhow!("missing fencing round record {}", token.round))?;
        let recorded: FencingToken = serde_json::from_slice(&bytes)?;
        anyhow::ensure!(
            recorded.lease_id == token.lease_id && recorded.holder_id == token.holder_id,
            "fencing lease mismatch for round {}",
            token.round
        );
        Ok(())
    }

    fn certify_generation(
        &self,
        token: &FencingToken,
        mut cert: CertifiedGeneration,
    ) -> Result<CertifiedGeneration> {
        self.verify_fencing(token)?;
        anyhow::ensure!(
            cert.owner == token.owner && cert.workload_id == token.workload_id,
            "certification owner/workload mismatch with fencing token"
        );
        anyhow::ensure!(
            cert.round == token.round && cert.holder_id == token.holder_id,
            "certification round/holder mismatch with fencing token"
        );
        anyhow::ensure!(
            cert.credential_epoch == token.credential_epoch,
            "certification credential epoch mismatch"
        );

        let mut state = self.resolve_state(&token.owner, &token.workload_id)?;
        let expected_gen = state.latest_generation + 1;
        anyhow::ensure!(
            cert.generation == expected_gen,
            "non-monotonic generation {} (expected {expected_gen})",
            cert.generation
        );
        let expected_parent = state
            .latest_certified
            .as_ref()
            .map(|c| c.manifest_digest.as_str());
        anyhow::ensure!(
            cert.parent_manifest_digest.as_deref() == expected_parent,
            "lineage mismatch: parent {:?} != certified head {:?}",
            cert.parent_manifest_digest,
            expected_parent
        );

        cert.certified_at_unix = unix_now();
        let bytes = serde_json::to_vec(&cert)?;
        let created = self.s3.put_object_if_absent(
            &Self::gen_key(&cert.owner, &cert.workload_id, cert.generation),
            &bytes,
        )?;
        anyhow::ensure!(
            created,
            "generation {} already certified for {}/{}",
            cert.generation,
            cert.owner,
            cert.workload_id
        );

        // Re-check fencing so a concurrent higher round doesn't go unnoticed.
        self.verify_fencing(token)?;

        state.latest_generation = cert.generation;
        state.latest_certified = Some(cert.clone());
        self.write_head_hint(&cert.owner, &cert.workload_id, &state);
        Ok(cert)
    }
}

/// Optional HTTP client for an external shared Quasar certification service
/// configured via `HANZO_VM_QUASAR_ENDPOINT` (+ optional `HANZO_VM_QUASAR_TOKEN`).
pub struct HttpQuasarAuthority {
    endpoint: String,
    token: Option<String>,
    agent: ureq::Agent,
}

impl HttpQuasarAuthority {
    pub fn new(endpoint: String, token: Option<String>) -> Self {
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(30)))
            .timeout_connect(Some(Duration::from_secs(10)))
            .build()
            .into();
        Self {
            endpoint: endpoint.trim_end_matches('/').to_string(),
            token,
            agent,
        }
    }

    pub fn from_env() -> Option<Self> {
        let endpoint = std::env::var("HANZO_VM_QUASAR_ENDPOINT")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?;
        let token = std::env::var("HANZO_VM_QUASAR_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Some(Self::new(endpoint, token))
    }
}

impl QuasarAuthority for HttpQuasarAuthority {
    fn head(&self, owner: &str, workload_id: &str) -> Result<Option<CertifiedGeneration>> {
        validate_id_segment("owner", owner)?;
        validate_id_segment("workload_id", workload_id)?;
        let url = format!("{}/v1/fencing/{owner}/{workload_id}/head", self.endpoint);
        let mut req = self.agent.get(&url);
        if let Some(ref t) = self.token {
            req = req.header("authorization", &format!("Bearer {t}"));
        }
        match req.call() {
            Ok(mut resp) => {
                let bytes = resp.body_mut().read_to_vec()?;
                let state: AuthorityHead = serde_json::from_slice(&bytes)?;
                Ok(state.latest_certified)
            }
            Err(ureq::Error::StatusCode(404)) => Ok(None),
            Err(e) => bail!("quasar head failed: {e}"),
        }
    }

    fn current_round(&self, owner: &str, workload_id: &str) -> Result<u64> {
        validate_id_segment("owner", owner)?;
        validate_id_segment("workload_id", workload_id)?;
        let url = format!("{}/v1/fencing/{owner}/{workload_id}/head", self.endpoint);
        let mut req = self.agent.get(&url);
        if let Some(ref t) = self.token {
            req = req.header("authorization", &format!("Bearer {t}"));
        }
        match req.call() {
            Ok(mut resp) => {
                let bytes = resp.body_mut().read_to_vec()?;
                let state: AuthorityHead = serde_json::from_slice(&bytes)?;
                Ok(state.highest_round)
            }
            Err(ureq::Error::StatusCode(404)) => Ok(0),
            Err(e) => bail!("quasar current_round failed: {e}"),
        }
    }

    fn acquire_round(
        &self,
        owner: &str,
        workload_id: &str,
        target_round: u64,
        holder_id: &str,
        credential_epoch: u64,
    ) -> Result<FencingToken> {
        let url = format!("{}/v1/fencing/acquire", self.endpoint);
        let mut req = self
            .agent
            .post(&url)
            .header("content-type", "application/json");
        if let Some(ref t) = self.token {
            req = req.header("authorization", &format!("Bearer {t}"));
        }
        let body = serde_json::to_vec(&serde_json::json!({
            "owner": owner,
            "workload_id": workload_id,
            "target_round": target_round,
            "holder_id": holder_id,
            "credential_epoch": credential_epoch,
        }))?;
        let mut resp = req
            .send(&body[..])
            .map_err(|e| anyhow::anyhow!("quasar acquire_round rejected: {e}"))?;
        let bytes = resp.body_mut().read_to_vec()?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    fn verify_fencing(&self, token: &FencingToken) -> Result<()> {
        let url = format!("{}/v1/fencing/verify", self.endpoint);
        let mut req = self
            .agent
            .post(&url)
            .header("content-type", "application/json");
        if let Some(ref t) = self.token {
            req = req.header("authorization", &format!("Bearer {t}"));
        }
        let body = serde_json::to_vec(token)?;
        req.send(&body[..])
            .map_err(|e| anyhow::anyhow!("quasar verify_fencing failed: {e}"))?;
        Ok(())
    }

    fn certify_generation(
        &self,
        token: &FencingToken,
        cert: CertifiedGeneration,
    ) -> Result<CertifiedGeneration> {
        let url = format!("{}/v1/fencing/certify", self.endpoint);
        let mut req = self
            .agent
            .post(&url)
            .header("content-type", "application/json");
        if let Some(ref t) = self.token {
            req = req.header("authorization", &format!("Bearer {t}"));
        }
        let body = serde_json::to_vec(&serde_json::json!({
            "token": token,
            "certification": cert
        }))?;
        let mut resp = req
            .send(&body[..])
            .map_err(|e| anyhow::anyhow!("quasar certify_generation rejected: {e}"))?;
        let bytes = resp.body_mut().read_to_vec()?;
        Ok(serde_json::from_slice(&bytes)?)
    }
}

/// Deterministic in-memory Quasar authority for unit and concurrency race tests.
#[derive(Default)]
pub struct InMemoryQuasarAuthority {
    inner: Mutex<HashMap<(String, String), MemState>>,
}

#[derive(Default)]
struct MemState {
    highest_round: u64,
    highest_credential_epoch: u64,
    rounds: HashMap<u64, FencingToken>,
    gens: HashMap<u64, CertifiedGeneration>,
    latest_generation: u64,
}

impl QuasarAuthority for InMemoryQuasarAuthority {
    fn head(&self, owner: &str, workload_id: &str) -> Result<Option<CertifiedGeneration>> {
        let guard = self.inner.lock().unwrap();
        Ok(guard
            .get(&(owner.to_string(), workload_id.to_string()))
            .and_then(|s| s.gens.get(&s.latest_generation).cloned()))
    }

    fn current_round(&self, owner: &str, workload_id: &str) -> Result<u64> {
        let guard = self.inner.lock().unwrap();
        Ok(guard
            .get(&(owner.to_string(), workload_id.to_string()))
            .map(|s| s.highest_round)
            .unwrap_or(0))
    }

    fn acquire_round(
        &self,
        owner: &str,
        workload_id: &str,
        target_round: u64,
        holder_id: &str,
        credential_epoch: u64,
    ) -> Result<FencingToken> {
        validate_id_segment("owner", owner)?;
        validate_id_segment("workload_id", workload_id)?;
        validate_id_segment("holder_id", holder_id)?;
        anyhow::ensure!(target_round >= 1, "fencing round must be >= 1");

        let mut guard = self.inner.lock().unwrap();
        let state = guard
            .entry((owner.to_string(), workload_id.to_string()))
            .or_default();
        anyhow::ensure!(
            credential_epoch >= state.highest_credential_epoch,
            "stale credential epoch {credential_epoch} < {}",
            state.highest_credential_epoch
        );
        anyhow::ensure!(
            target_round == state.highest_round + 1,
            "fencing round {target_round} already claimed or out of sequence (current {})",
            state.highest_round
        );
        let token = FencingToken {
            owner: owner.to_string(),
            workload_id: workload_id.to_string(),
            round: target_round,
            holder_id: holder_id.to_string(),
            lease_id: new_lease_id(owner, workload_id, target_round, holder_id),
            credential_epoch,
            acquired_at_unix: unix_now(),
        };
        state.highest_round = target_round;
        state.highest_credential_epoch = state.highest_credential_epoch.max(credential_epoch);
        state.rounds.insert(target_round, token.clone());
        Ok(token)
    }

    fn verify_fencing(&self, token: &FencingToken) -> Result<()> {
        let guard = self.inner.lock().unwrap();
        let state = guard
            .get(&(token.owner.clone(), token.workload_id.clone()))
            .ok_or_else(|| anyhow::anyhow!("no active fencing state"))?;
        anyhow::ensure!(
            token.credential_epoch >= state.highest_credential_epoch,
            "stale credential epoch {} < {}",
            token.credential_epoch,
            state.highest_credential_epoch
        );
        anyhow::ensure!(
            token.round == state.highest_round,
            "writer fenced: round {} < active round {}",
            token.round,
            state.highest_round
        );
        let recorded = state
            .rounds
            .get(&token.round)
            .ok_or_else(|| anyhow::anyhow!("missing round"))?;
        anyhow::ensure!(recorded.lease_id == token.lease_id, "lease mismatch");
        Ok(())
    }

    fn certify_generation(
        &self,
        token: &FencingToken,
        mut cert: CertifiedGeneration,
    ) -> Result<CertifiedGeneration> {
        let mut guard = self.inner.lock().unwrap();
        let state = guard
            .get_mut(&(token.owner.clone(), token.workload_id.clone()))
            .ok_or_else(|| anyhow::anyhow!("no active fencing state"))?;
        anyhow::ensure!(
            token.credential_epoch >= state.highest_credential_epoch,
            "stale credential epoch"
        );
        anyhow::ensure!(
            token.round == state.highest_round,
            "writer fenced: round {} < active round {}",
            token.round,
            state.highest_round
        );
        let recorded = state
            .rounds
            .get(&token.round)
            .ok_or_else(|| anyhow::anyhow!("missing round"))?;
        anyhow::ensure!(recorded.lease_id == token.lease_id, "lease mismatch");
        let expected_gen = state.latest_generation + 1;
        anyhow::ensure!(
            cert.generation == expected_gen,
            "non-monotonic generation {} (expected {expected_gen})",
            cert.generation
        );
        let expected_parent = state
            .gens
            .get(&state.latest_generation)
            .map(|c| c.manifest_digest.as_str());
        anyhow::ensure!(
            cert.parent_manifest_digest.as_deref() == expected_parent,
            "lineage mismatch"
        );
        cert.certified_at_unix = unix_now();
        state.latest_generation = cert.generation;
        state.gens.insert(cert.generation, cert.clone());
        Ok(cert)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    #[test]
    fn racing_restores_produce_strictly_one_winner_and_fence_previous_writer() {
        let quasar = Arc::new(InMemoryQuasarAuthority::default());
        let tok1 = quasar.acquire_round("org1", "vm1", 1, "host-a", 1).unwrap();
        quasar
            .certify_generation(
                &tok1,
                CertifiedGeneration {
                    owner: "org1".into(),
                    workload_id: "vm1".into(),
                    generation: 1,
                    round: 1,
                    manifest_digest: "a".repeat(64),
                    parent_manifest_digest: None,
                    disk_root: "b".repeat(64),
                    kind: SuspendKind::FullSuspend,
                    holder_id: "host-a".into(),
                    credential_epoch: 1,
                    certified_at_unix: 0,
                },
            )
            .unwrap();

        // 8 second-host contenders race simultaneously for round 2.
        let contenders = 8;
        let barrier = Arc::new(Barrier::new(contenders));
        let mut handles = Vec::new();
        for i in 0..contenders {
            let q = quasar.clone();
            let b = barrier.clone();
            handles.push(std::thread::spawn(move || {
                b.wait();
                q.acquire_round("org1", "vm1", 2, &format!("host-racer-{i}"), 2)
            }));
        }
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let winners: Vec<_> = results.into_iter().filter_map(Result::ok).collect();
        assert_eq!(
            winners.len(),
            1,
            "racing restores must have strictly one winner"
        );

        // Host A (round 1, credential_epoch 1) is now fenced and cannot certify generation 2.
        assert!(quasar.verify_fencing(&tok1).is_err());
        let stale_cert = quasar.certify_generation(
            &tok1,
            CertifiedGeneration {
                owner: "org1".into(),
                workload_id: "vm1".into(),
                generation: 2,
                round: 1,
                manifest_digest: "c".repeat(64),
                parent_manifest_digest: Some("a".repeat(64)),
                disk_root: "d".repeat(64),
                kind: SuspendKind::FullSuspend,
                holder_id: "host-a".into(),
                credential_epoch: 1,
                certified_at_unix: 0,
            },
        );
        assert!(stale_cert.is_err(), "fenced writer must be rejected");

        // Stale credential epoch cannot claim round 3 either.
        assert!(quasar
            .acquire_round("org1", "vm1", 3, "host-stale", 1)
            .is_err());

        // Winner at round 2 can certify generation 2 cleanly.
        let winner = &winners[0];
        let cert2 = quasar
            .certify_generation(
                winner,
                CertifiedGeneration {
                    owner: "org1".into(),
                    workload_id: "vm1".into(),
                    generation: 2,
                    round: 2,
                    manifest_digest: "e".repeat(64),
                    parent_manifest_digest: Some("a".repeat(64)),
                    disk_root: "f".repeat(64),
                    kind: SuspendKind::FullSuspend,
                    holder_id: winner.holder_id.clone(),
                    credential_epoch: 2,
                    certified_at_unix: 0,
                },
            )
            .unwrap();
        assert_eq!(cert2.generation, 2);
        assert_eq!(quasar.head("org1", "vm1").unwrap().unwrap().generation, 2);
    }
}
