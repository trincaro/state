# Verify Trincaro-State v0.1.0-rc.2

Obtain this policy, the authorized tag commit (40 lowercase hex digits),
source commit and SHA256SUMS digest independently from a trusted maintainer
record. Do not trust policy or identifiers from an unverified download.
Use a trusted Cosign 3.1.7 installation and current Sigstore trust roots.
In a clean private directory containing only the release files, set
RELEASE_COMMIT and SUMS_SHA256 from that independent record. Run in Bash:

```bash
set -euo pipefail
[[ $RELEASE_COMMIT =~ ^[0-9a-f]{40}$ && $SUMS_SHA256 =~ ^[0-9a-f]{64}$ ]]
printf '%s  SHA256SUMS\n' "$SUMS_SHA256" | sha256sum --strict -c -
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/trincaro/state/.github/workflows/release-rc2.yml@refs/tags/v0.1.0-rc.2 \
  --certificate-github-workflow-repository trincaro/state \
  --certificate-github-workflow-ref refs/tags/v0.1.0-rc.2 \
  --certificate-github-workflow-trigger workflow_dispatch \
  --certificate-github-workflow-sha "$RELEASE_COMMIT" SHA256SUMS
sha256sum --strict -c SHA256SUMS
```

The bundle authenticates the **manifest**; its digests cover every payload,
including PROVENANCE.json and SBOM.json. Require exactly the manifest,
its bundle and its listed regular files. Compare provenance source commit,
archive hash, lock digest and SBOM with the approved inventory. The signing
commit adds packaging controls only. Reject any other identity, PR, branch,
tag, missing file or verification error. Never disable transparency checks.
Ignore platform-generated repository downloads; they are not this kit.

Check the tar member list before extracting as an unprivileged user into
an empty directory. Require only regular files beneath the single
trincaro-state-0.1.0-rc.2 prefix, no duplicates, links, absolute or traversal
paths. Compare every extracted file and SHA-256 with SBOM.json files before
following OPERATIONS.md. Retain all assets and the verified identity record.
No bundle means an unsigned staging package, not a verified release.
