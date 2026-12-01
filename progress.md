# Kiri integration and audit progress

- Started December 1, 2026 from installed source `b95bdcb` and fork/main `6d0c7a5`.
- The integration preserves the installed mount isolation, kernel configuration, and patched dependency pin while incorporating the fork changes.
- Seventeen merge conflicts are assigned by subsystem. The host and guest will be rebuilt together.
- Standard audit budget: 40 agent invocations. The initial dependency scan found zero vulnerability advisories and two informational warnings. The release and live installation are pending verification.
- All 17 merge conflicts are resolved. The host and guest use protocol 15 with explicit relay EOF frames. Proxy policy is reapplied at each redirect.
- Added fork release notes and documented the paired host and guest rebuild and isolated smoke test.
- The first workspace build found an HTTP response tuple mismatch introduced by the merge. Corrected the caller and restarted the workspace suite.
