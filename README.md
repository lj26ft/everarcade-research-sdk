# EverArcade Research SDK

**0.1.0rc1 — offline release candidate.** Package existing computational research as portable evidence, verify artifact integrity, reproduce a trusted Python workload and export a deterministic ZIP. No dependencies at runtime. Apache-2.0.

This SDK uses an engine-neutral preview manifest shared with the EverArcade gaming SDK, referencing the candidate world.evr standards snapshot `d5079097046815c5cdba3311e6b91dad774b35fa` and a dependency-closed 14-module research profile. It is **not a ratified native world.evr wire format, runtime, or certification.** It does not modify or require a governed runtime, HotPocket, Xahau, a wallet, or paid hosting. No scientific research data or unpublished results are included.

## Install

Python 3.10+. From a checkout:

```sh
python -m pip install .
evr-research --version
```

Or run offline without installation:

```sh
PYTHONPATH=src python -m everarcade_research --version
```

Build tools (setuptools) are required for installation from source. No runtime third-party packages. See SECURITY.md before replay.

## Run the synthetic example

Use a fresh directory (do not put the destination inside the source):

```sh
evr-research build \
  --source examples/synthetic --destination example-bundle \
  --world synthetic-sum --protocol examples/protocol.json \
  --expected-stdout examples/expected.stdout
```

The command prints a JSON record containing the manifest SHA-256. Obtain the expected pin through a trusted channel independent of the bundle. Save it as PIN, then:

```sh
evr-research verify example-bundle --pin "$PIN"
# Only for code you reviewed and trust. This is not a sandbox.
evr-research replay example-bundle --pin "$PIN" --trust-code
evr-research pack example-bundle portable.zip --pin "$PIN"
evr-research unpack portable.zip restored-bundle --pin "$PIN"
evr-research verify restored-bundle --pin "$PIN"
node interop/portable.mjs restored-bundle "$PIN"
```

`PIN` is the manifest SHA-256, not the ZIP SHA-256. The ZIP command prints its separate archive digest. Repeated packing of identical content produces the same ZIP bytes. Archive import verifies before exposing a destination. Never execute a downloaded workload just because its bytes match.

## Integrate existing Python code

A curated directory contains existing code, inputs, protocol and frozen results. Explicitly list every file and its role. Provide expected stdout from an already reviewed run. The SDK never runs code during build, verify, pack or unpack.

```python
from everarcade_research import build, verify_bundle, replay
pin = build(
    "curated-study", "study-bundle", "my-study", "study.py",
    {"roles": {"study.py": "code", "observations.csv": "input"},
     "description": "Existing study",
     "seed_policy": "fixed seeds stated in study protocol",
     "expected_exit": 0},
    expected_stdout=b"42\n",
)
print(verify_bundle("study-bundle", pin))
# Explicit local trusted-code execution only:
print(replay("study-bundle", pin, trust_code=True))
```

Replay copies an immutable package to a disposable directory before running a Python entry point. It checks the pinned interpreter descriptor, strips inherited environment (does not isolate the filesystem/network), compares the exact stdout against the pinned expectation and verifies the copied artifacts again. Failed exit, timeout, too much output or modified bundle are refused. Stderr is hashed but not compared because diagnostic timing may differ. The current profile requires a workload that leaves the packaged tree unchanged. An environment descriptor is not a full dependency lock or hermetic execution environment.

## Evidence classifications

| Result | Meaning |
|---|---|
| PACKAGE_CREATED | A local package and manifest were constructed. |
| ARTIFACT_INTEGRITY_ONLY | Every declared file matches an external manifest pin. |
| TRUSTED_LOCAL_WORKLOAD_REPLAY_MATCH | Reviewed local code executed with matching output and unchanged artifacts. |
| ARCHIVE_CREATED | Deterministic transport archive created. |
| REFUSED | A stated validation gate failed. |

Native replay, outside operator validation and scientific validity are NOT_RUN or NOT_ASSERTED, regardless of these successes. Checksums cannot prove scientific truth, origin, authority, or that a claim was independently reproduced.

## Interoperability

The preview schema and JavaScript verifier in `interop/` enable Python and JavaScript consumers to verify identical bytes. A raw scientific dataset can be arbitrary bytes; manifest metadata uses restricted ASCII canonical JSON and safe integers. The SDK cannot accept arbitrary native packages or issue native receipts. Game SDK users may share the preview manifest without requiring a blockchain.

See SECURITY.md and INTEROP.md for explicit boundaries, file limits and acceptance rules. Future work: pinned environments/dependency and container support, numeric tolerance and ensemble semantics, failed trial and workflow capture, checkpoint recovery, scientific repository metadata/provenance export and approved native host integration.

## Test

```sh
PYTHONPATH=src python -B -m unittest discover -s tests -p 'test_*.py' -v
```

Node 22+ is needed for cross-language tests. A CI matrix template is provided for opt-in use; no hosted workflow enabled. The synthetic example and tests are the only public data.
