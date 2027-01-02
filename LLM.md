# hanzoai/vm — LLM.md

Hanzo microVM layer (`hanzo-vm`, Rust). Boots a disposable Linux guest on a host (`Virtualization.framework` on macOS arm64, KVM `crates/vm-linux` on Linux arm64, `cloud-hypervisor` `crates/vm-ch` on Linux x86_64) with copy-on-write root disk and zero host mutation.

## Vocabulary & Transport
- `vm`: local microVM booted on a host we control (this repo); `sandbox`: hosted `/v1/sandbox` lease in Hanzo Cloud; `machine`: host (`Visor`).
- Control plane: `zap+unix://` (`HANZO_VM_ZAP_SOCKET`) with `SO_PEERCRED` verification; guest/CRI execution: `zap+vsock://` with per-guest CID and 256-bit auth token.

## Canonical Standards (HIP-1528)
- **Naming**: plain CS/systems nouns only (`db`, `lease`, `id`, `idempotency`, `redact`, `geo`, `meter`, `drain`, `rpc`, `cluster`, `testutil`); ban poetic/thesaurus-Latin names (`locus`, `tenure`, `mint`, `once`, `scrub`, `locate`, `supply`, `plane`, `coord`, `kit`, `seam`, `wire`, `forge`).
- **Data**: 1 DB per service (`<service>.db` SQLite OSS <-> `<service>` Postgres DB on shared `hanzo-sql`) + `org_id` + fail-closed RLS; zero `s_<52>` schemas except lazy-only `base`; heavy append-only data in `hanzo-datastore` + `s3`.
- **Transport**: unified Pure-PQ mTLS 1.3 ZAP `:9999` (`zap://<host>.zt`) + local UDS; zero HTTP consensus or legacy ports; optional external JSON-RPC only (`127.0.0.1:3690` `hanzod`, `:9630` `luxd`, `:2000` `zood`).
- **Coordination**: multi-agent state and runs go through `hanzo-mcp` (`memory`, `tracker`, `agent`/`inbox`, `think`, `research` ledger).
- **Git & CI**: pushes, PRs, issues, reviews, and CI live strictly on Hanzo Factory (`git@git.zt` / `https://factory.hanzo.ai`) — zero GitHub pushes, zero host builds.
- **Project memory**: `LLM.md` is the only tracked agent doc; keep `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, and `QWEN.md` as local gitignored symlinks to `LLM.md`.
