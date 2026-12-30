# Staged OCI delivery for the Hanzo Cloud image

Disabled unless the trusted service environment sets
`HANZO_OCI_CLOUD_IAM=oci.hanzo.ai/hanzo-inc/cloud` in both K3s and the
runtime. A present, empty or invalid setting refuses this image. The runtime
also requires `HANZO_OCI_CLOUD_IAM_CA` pointing to an absolute, protected PEM
file containing the approved public CA. No ambient trust roots are added.

With the feature active, every explicit CRI PullImage for the repository must
name a sha256 digest. Only the existing ZAP1 RegistryToken field may carry
the dedicated IAM access token. ServerAddress must be exactly
`https://oci.hanzo.ai/v2/hanzo-inc/cloud`. The marker and compact wire
format select transport only. Git must verify IAM authorization on every
object. Never install the token in registries.yaml or imagePullSecrets.

The direct client permits only HTTPS to oci.hanzo.ai using TLS 1.3,
ML-KEM-1024, ML-DSA-65 handshake signatures and ML-DSA-65/87 certificate
signatures. It never resolves a mirror, uses a proxy, follows a redirect,
or responds to an authentication challenge. All index, manifest, config
and layer URLs must carry canonical sha256 digests under the exact repository.
The response must be 200 with one matching Docker-Content-Digest. Cold pulls
retain the runtime's content hash checks and ordered extraction. A cached
PullImage performs an authenticated HEAD before returning a local reference.
ImageStatus is a local inventory request. IfNotPresent can skip PullImage.

## Release prerequisites

Keep the feature off until these checks are complete.

* Install the issuer's explicit scope check and the Git application grant
  verifier first. Obtain independent owner approval for the exact client,
  subject, membership, repository, immutable package ID and short lifetime.
* Verify a dedicated PQ certificate with DNS name oci.hanzo.ai and protected
  routing to the Git writer. A conventional public certificate fails closed.
  The existing loopback relay to an HTTP writer does not prove end-to-end
  protection. Require verified native PQ for all off-host hops.
* Upgrade every possible target runtime before the K3s credential adapter
  and provider are enabled. An older runtime may forward a registry token to
  a configured mirror. Never mix such a runtime with this credential supply.
* Prove the provider path in isolation before staging production. Use a
  synthetic short-lived identity with real policy checks and cold pulls of
  an approved dual-architecture test digest. Verify both platforms, the
  expected config IDs, denial after grant removal and no alternate requests
  on redirects, missing grants, failed TLS, and unavailable backends.
  A warm cache hit is insufficient.
* To roll back, stop credential supply and drain outstanding pulls and grants
  first. Keep the repository held while disabling the feature. Do not resume
  a shared credential path or downgrade while dedicated tokens are usable.

No issuer bindings, credentials, grants, provider binary or production
configuration are installed by this code.
