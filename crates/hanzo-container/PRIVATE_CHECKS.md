# Private Factory checkout admission

This change grants no access and enables no workflow. It only narrows the
fixed checks-init and runner checks-source commands used by the reviewed
hanzoai/git checks template. The controller still has to verify the suspended
assignment, both immutable image digests, exact Pod template, Pod and Job UID,
expiry and handoff receipt. Never run private source on a generic runner.

## Runtime contract

The Linux process adapter shares the K3s guest kernel. It requires the
original sandbox UID and CNI attachment. The key creator and source worker
each run in another new network namespace with loopback only. Only the
receiver needs the isolated Pod network. An own-kernel request may never
fall back to the process adapter. Both the simulator and the current native
VM exec transport reject these commands because they cannot enforce the
per-process volume contract.

The key creator writes keys on Pod memory and a public pin in the kubelet
termination file. The receiver reads keys and writes source. The worker gets
the source read-only, a different writable scratch tmpfs at /tmp, and no
key volume. A missing or misbound mount, writable source, failed remount,
incorrect effective flags, absent filter or failed identity transition
prevents execution. The image root is read-only. Additional exec is denied.

## Release gate

Keep the workflow disabled until all of the following are proven in an
isolated rehearsal on the exact guest and images.

- Prove inherited RuntimeDefault policy on the trusted launcher. The adapter
  can detect an active seccomp filter, but cannot attest which policy it
  applies. CRI here carries no verified profile identity.
- Verify CNI deny-egress and controller-only ingress for the receiver,
  closed service-account automount, no host namespaces or host mounts, and
  no other sidecars. A separate netns alone does not prove NetworkPolicy.
- Verify effective memory-backed emptyDir mounts, enforced limits, group
  1000 writes, cleanup on failure, and enough scratch for the offline
  immutable toolchain and verified dependency cache.
- Exercise real mount and namespace operations with the installed tools.
  Offline unit tests simulate the bind/remount failures and validate kernel
  metadata parsing. They do not attest the privileged guest setup.

Run `cargo test --locked --offline -p hanzo-container` in a disposable
environment with loopback enabled. The delegated cgroup tests have their own
prerequisites and stay separate.
