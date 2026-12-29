//! Conditional writes against an in-process S3 that fails on request.

use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use crate::quasar::{CertifiedGeneration, QuasarAuthority, S3QuasarAuthority, SuspendKind};
use crate::s3::{S3ChunkStore, S3Config};

/// What happens to one conditional PUT.
enum Fault {
    /// The object is stored, then the connection closes without a reply.
    StoredReplyLost,
    /// The object is stored, but the reply is a 500.
    StoredThen500,
    /// Nothing of ours is stored, the reply is a 500, and a rival's object
    /// is there by the time we retry.
    RivalThen500(&'static [u8]),
}

#[derive(Default)]
struct State {
    objects: HashMap<String, Vec<u8>>,
    /// Applied to conditional PUTs in order. Once empty, they behave normally.
    faults: VecDeque<Fault>,
}

/// Enough S3 for `If-None-Match: *`: PUT, GET, 404 and 412.
struct FakeS3 {
    endpoint: String,
    state: Arc<Mutex<State>>,
}

impl FakeS3 {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(Mutex::new(State::default()));
        let shared = state.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                // A client that hangs up early only ends its own request.
                let _ = answer(stream, &shared);
            }
        });
        FakeS3 { endpoint, state }
    }

    fn store(&self) -> S3ChunkStore {
        S3ChunkStore::new(S3Config {
            endpoint: self.endpoint.clone(),
            bucket: "vm".into(),
            region: "us-east-1".into(),
            access_key: "key".into(),
            secret_key: "secret".into(),
            prefix: "chunks".into(),
        })
    }

    fn fail_next(&self, fault: Fault) {
        self.state.lock().unwrap().faults.push_back(fault);
    }

    fn faults_left(&self) -> usize {
        self.state.lock().unwrap().faults.len()
    }
}

/// Serve one request, then close the connection.
fn answer(stream: TcpStream, state: &Mutex<State>) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut words = line.split_whitespace().map(str::to_owned);
    let (Some(method), Some(path)) = (words.next(), words.next()) else {
        return Ok(());
    };
    let (mut length, mut conditional) = (0, false);
    loop {
        line.clear();
        reader.read_line(&mut line)?;
        let header = line.trim().to_ascii_lowercase();
        if header.is_empty() {
            break;
        }
        if let Some(value) = header.strip_prefix("content-length:") {
            length = value.trim().parse().unwrap();
        }
        conditional |= header.starts_with("if-none-match:");
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body)?;

    let (status, reply) = {
        let mut state = state.lock().unwrap();
        if method == "GET" {
            match state.objects.get(&path) {
                Some(object) => (200, object.clone()),
                None => (404, Vec::new()),
            }
        } else if conditional && state.objects.contains_key(&path) {
            (412, Vec::new())
        } else {
            let fault = conditional.then(|| state.faults.pop_front()).flatten();
            let (object, status) = match fault {
                None => (body, 200),
                Some(Fault::StoredThen500) => (body, 500),
                Some(Fault::RivalThen500(rival)) => (rival.to_vec(), 500),
                Some(Fault::StoredReplyLost) => {
                    state.objects.insert(path, body);
                    return Ok(());
                }
            };
            state.objects.insert(path, object);
            (status, Vec::new())
        }
    };
    let mut stream = reader.into_inner();
    write!(
        stream,
        "HTTP/1.1 {status} Fake\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        reply.len()
    )?;
    stream.write_all(&reply)
}

#[test]
fn conditional_put_recognizes_its_own_write_when_the_reply_was_lost() {
    for fault in [Fault::StoredReplyLost, Fault::StoredThen500] {
        let fake = FakeS3::start();
        fake.fail_next(fault);
        assert!(fake.store().put_object_if_absent("claim", b"ours").unwrap());
        assert_eq!(fake.faults_left(), 0);
    }
}

#[test]
fn conditional_put_loses_to_a_rival_that_wrote_between_retries() {
    let fake = FakeS3::start();
    fake.fail_next(Fault::RivalThen500(b"rival"));
    let store = fake.store();
    assert!(!store.put_object_if_absent("claim", b"ours").unwrap());
    assert_eq!(store.get_object("claim").unwrap().unwrap(), b"rival");
}

#[test]
fn conditional_put_without_a_retry_reports_an_existing_object() {
    let store = FakeS3::start().store();
    assert!(store.put_object_if_absent("claim", b"same").unwrap());
    assert!(!store.put_object_if_absent("claim", b"same").unwrap());
}

#[test]
fn fencing_round_and_generation_survive_a_lost_reply() {
    let fake = FakeS3::start();
    let quasar = S3QuasarAuthority::new(fake.store());
    let previous = quasar.acquire_round("org", "vm", 1, "host-a", 1).unwrap();

    fake.fail_next(Fault::StoredReplyLost);
    let token = quasar
        .acquire_round("org", "vm", 2, "host-b", 1)
        .expect("the only contender for round 2 must win it");
    quasar.verify_fencing(&token).unwrap();
    assert!(quasar.verify_fencing(&previous).is_err());

    fake.fail_next(Fault::StoredReplyLost);
    let cert = quasar
        .certify_generation(
            &token,
            CertifiedGeneration {
                owner: "org".into(),
                workload_id: "vm".into(),
                generation: 1,
                round: 2,
                manifest_digest: "a".repeat(64),
                parent_manifest_digest: None,
                disk_root: "b".repeat(64),
                kind: SuspendKind::DiskOnly,
                holder_id: "host-b".into(),
                credential_epoch: 1,
                certified_at_unix: 0,
            },
        )
        .expect("a stored certification must be reported as certified");
    assert_eq!(quasar.head("org", "vm").unwrap(), Some(cert));
    assert_eq!(fake.faults_left(), 0);
}
