# Source kit dependency notices

This kit does not contain a vendor tree, compiled dependencies, protoc
executables or generated Rust bindings. It includes a modified OpenRaft
adapter (NOTICE and crates/state-runtime/third-party/openraft/Apache-2.0.txt).
Retain its original header, license and change notice. The protocol is built
from local inputs at build time. Test vectors and examples are not credentials.

The companion SBOM identifies dependencies by exact locked version and checksum;
see DEPENDENCIES.tsv for declared terms. These are registry declarations,
not a blanket clearance for downstream redistribution. Resolve each OR
choice, keep both sides of AND, confirm legacy slash expressions upstream.
Before distributing compiled or vendored derivatives collect applicable
copyright, permission, disclaimer, change and NOTICE texts. Pay particular
attention to ring (Apache AND ISC and bundled native code), matchit (MIT
AND BSD-3-Clause), unicode-ident (also Unicode-3.0), dalek BSD terms,
webpki ISC, and native tooling. The protoc-bin-vendored wrapper license
does not by itself clear redistribution of embedded compiler binaries.
Review the effective graph and generated outputs again for each downstream
artifact. No binary distribution is proposed here.

Preview maintenance revision: updated curve25519-dalek, rustix, rustls,
rustls-webpki, serde_json and tokio without changing their declared
license expressions. See DEPENDENCIES.tsv for versions. The locked
chrono and rustls-pemfile releases carry upstream maintenance notices
(RUSTSEC-2026-0543 and RUSTSEC-2025-0134); track their replacement.
