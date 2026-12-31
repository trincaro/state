# Developer Preview security

Fabio Craviolatti is the project and initial security maintainer. Coverage:
the 0.1.0-rc.1 Linux x86_64 embedded profiles in RELEASE.md. Not a
production service. Experimental integrations, conversions and unsupported
recoveries are outside support. Maintenance and coordinated disclosure are
best effort; no commercial response-time guarantee or fixed support lifetime.

## Reporting privately

Preferred channel: GitHub Private Vulnerability Reporting for
trincaro/state. **Not verified operational at preparation.**
If available, open Security → Report a vulnerability and confirm the private
destination before submission. Otherwise use an already authenticated
private maintainer contact to arrange a protected exchange. If none exists,
request a private channel without disclosing details. Never submit sensitive
information in issues, pull requests, logs or public discussions.

Include the artifact digest, feature set, affected boundary, minimal redacted
observations and containment status. Never send credentials, raw stores,
pin files or sensitive traces. Keep originals under restricted custody.
On suspected identity, authorization or persistence failure, fence writes and
provisioning, preserve exact pending operations and escalate; do not rebootstrap.

The maintainer coordinates confidential triage, affected-version and dependency
review, containment, independently reviewed fixes, notices and disclosure
timing with reporters and upstream maintainers. Review locked dependencies
against current advisories before release and when notified. Revalidate
changed boundaries before publishing replacements. Suspected release
identity compromise requires stopping signing and distribution, preserving
audit records and independently notifying recipients before changing trust.
