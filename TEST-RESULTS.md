# Release candidate local test results

Version: 0.1.0rc1. Environment: Linux, CPython 3.12.16, Node 24.24.0. Date: 2026-12-18. No network or paid compute was used for these local tests; no hosted CI triggered.

- 36/36 tests passed, including independently implemented Python and JavaScript artifact verification, altered data, wrong pins, wrong module set, noncanonical JSON, symlinks, malformed archives, traversal, duplicate paths, archive case alias, file/directory conflict, directory overlap, mismatched environment, incorrect stdout, output cap, timeout, nonzero exit, and explicit trusted-code opt-in.
- Built wheel twice at the same SOURCE_DATE_EPOCH and compared identical bytes. Installed the wheel in a clean venv without dependencies or package index access.
- Synthetic workflow round trip: CLI build, verify, trusted replay, deterministic ZIP pack, verified unpack and JavaScript verification; restored workload matched.
- Gaming portable envelope matches the public gaming SDK review branch; the 92 preexisting and 21 new game SDK tests were run separately in the previous engineering review. Neither historical ledger checks nor native host qualification was rerun here.
- Native host replay, independent operator run, HPC/GPU numerical equivalence and scientific validity remain unestablished. Host/runtime unchanged. Public repository includes synthetic fixtures only.
