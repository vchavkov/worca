# One-time CoreDNS ARM64 publication

This produces the scratch CoreDNS 1.14.3 resolver for WorCA: Linux ARM64,
UID/GID `65532:65532`, TCP and UDP port `1053`, no file capabilities. It uses
only the pinned upstream executable and license, without a base image or a
container build. The expected **image manifest** (not the OCI layout index) is
`sha256:bb73ad00c5fcd87ae73fd699c102d7de07ffa761d6d1a1f4ac78ee945c1c3ce7`.

## Offline verification

Place read-only copies of `coredns_1.14.3_linux_arm64.tgz`, its `.sha256`
sidecar, and `LICENSE` from upstream revision
`17fceec6d93fd1dde5ba6888c363f131ff6d647f` in a local input directory. The
builder verifies the pinned SHA-256 of all three files and the extracted ELF;
it never runs that ELF. Keep inputs and outputs out of Git.

```sh
python3 -I deploy/scripts/coredns/build.py build "$UPSTREAM_DIR" "$SCRATCH/new-oci"
python3 -I deploy/scripts/coredns/test_publish.py "$UPSTREAM_DIR"
```

The tests require Skopeo and use local storage plus fixtures for downloads,
authentication, and registry responses. The expected digest is checked after
compression and before authentication; a different compression runtime must
reproduce the same bytes, not update the pin or convert media types.

## After separate approval

Use the existing `aks-image.yml` manual workflow on `dev` in the personal fork,
with `publish_resolver` enabled. The default dispatch still publishes only the
app and gateway. Before authorizing the resolver run, confirm the reviewed
workflow revision and the existing `worca-dev-publish` environment's registry
and federated publisher identity. That identity needs only the separately
approved Repository Writer assignment scoped by ABAC to `worca/coredns`; do
not replace the identity, widen its existing grant, or change the workflow
trust. If a prerequisite is missing, leave the run on hold.

The job writes only the pinned digest, without a tag. It reports an immutable
reference only after hashing the raw manifest read back by digest. A failed
read-back is not successful publication. Confirm that untagged retention will
not expire the resolver before use. Native ARM64 pull and readiness, any chart
pin, and rollout are separate operations; this workflow does none of them.
After the verified one-time run, retire this dispatch option and coordinate
removal of the separately scoped grant.
