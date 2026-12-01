# Kiri integration and audit progress

- Started December 1, 2026 from installed source `b95bdcb` and fork/main `6d0c7a5`.
- The integration preserves the installed mount isolation, kernel configuration, and patched dependency pin while incorporating the fork changes.
- Seventeen merge conflicts are assigned by subsystem. The host and guest will be rebuilt together.
- Standard audit budget: 40 agent invocations. The initial dependency scan found zero vulnerability advisories and two informational warnings. The release and live installation are pending verification.
- All 17 merge conflicts are resolved. The host and guest use protocol 15 with explicit relay EOF frames. Proxy policy is reapplied at each redirect.
- Added fork release notes and documented the paired host and guest rebuild and isolated smoke test.
- The first workspace build found an HTTP response tuple mismatch introduced by the merge. Corrected the caller and restarted the workspace suite.
- The isolated macOS engine ran Alpine and passed a real vsock half-close test with a paused upload. The ARM64 kernel configuration retained its hardening options.
- The audit identified and the branch addressed Share teardown and cancellation, relay response preservation after a terminal error, and Windows helper and Forge integrity. Independent source review confirmed the Windows fixes. Windows runtime checks remain pending.
- On the integrated macOS tree, 1,301 unit tests passed and four focused Chrome files passed 35 assertions. Corrected the Buildx integration fixture so it keeps a writable temporary directory after clearing the child environment. Retesting.
- The standard audit recorded 13 units. Four lacked independent baseline review, and two require native Windows observations. Audit coverage is partial.
- The Windows target and test sources cross-checked with `cargo check`. Native Windows behavior remains unverified.
- Two later lifecycle corrections release a failed storage reservation and prevent reuse of a partially configured bind. The storage regression passed, and both guest regression tests passed inside the disposable VM.
- The broader browser runner started 77 files and printed 216 pass entries with zero recorded failures before it was stopped during page compaction. The four focused Mac cases passed in full.
- The five Buildx passthrough tests, all 93 Windows fixture tests, and the tooling tests passed. The Windows cross-check passed after private-directory staging was added to WSL sync.
- Built a Developer ID-signed fast-profile Mac preview from `3689c2a`. Its isolated engine ran Alpine and built and ran a native Forge image. An independent release gate remains blocked on baseline audit coverage and native Windows verification. Replacing the installed app and restarting the live engine awaits authorization.
- Installed the signed Kiri 0.3.1 Mac bundle after approval. The live engine and Alpine smoke passed, all six workloads from the cutover inventory recovered, and PostgreSQL accepted connections through the restarted engine. Retained the previous app and a stopped-state APFS data snapshot.
