# Trincaro-State — 0.1.0-rc.1

Open Source Developer Preview for Linux x86_64. Embed the Rust library
in a trusted application; this is not a turnkey server or production SLA.
[Release scope](RELEASE.md) · [Operations](OPERATIONS.md) ·
[Verification](VERIFY.md) · [Security](SECURITY.md).

Run the offline policy example after obtaining the locked dependencies:

```sh
cargo run --frozen -p trincaro-state-runtime --example storage
cargo run --frozen -p trincaro-state-runtime --features authority-redb --example storage
```

The example checks selection without provisioning. See OPERATIONS.md for
founding, peer authentication, consumer operations and recovery. No test
identity, caller-provided principal or example value confers authority.

Apache-2.0 for first-party material; commercial adoption permitted.
See [LICENSE](LICENSE), [NOTICE](NOTICE) and [dependency terms](THIRD_PARTY_NOTICES.md).
Test-only synthetic histories and vectors are included to compile the
workspace, not as credentials, product features or deployment examples.
