# CAIN-42 study — org1-cognitive-organism-2026-11-29

**AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**

One sealed study, one repository. **Why:** A cognitive organism on real CLADDER stories: measure the surface gap, inherit, compose, transfer.

- [STUDY.md](STUDY.md) — seal, verdict, contents and limits
- `bundle/org1-cognitive-organism-2026-11-29/` — the sealed artifacts and the standalone verifier
- Audit: see [Audit it yourself](#audit-it-yourself)

The verdict is the bundle's own, copied as-is. A negative or partial result is published the same way a positive one is.

**AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**

## Audit it yourself

```bash
git clone --depth 1 https://github.com/cainstudio/cain-42-study-org1 && cd cain-42-study-org1
python3 -m venv v && v/bin/pip install -r requirements-audit.txt
v/bin/python verify_all.py --full        # run every bundle's verifier (can take several minutes)
v/bin/python verify_all.py               # quick: integrity checks; a skipped verifier shows as PARTIAL, not PASS
```

For each bundle, `verify_all.py` checks the OMEGA seal's Ed25519 signature, recomputes the Merkle root inside that seal, hashes every file, compares all names and bytes with a signed content ledger, and runs the bundle's own verifier on a clean copy. Exit code 0 means every bundle passed; 1 means a check failed; 2 means something was not checked.

**Our own full run: 1 of 1 PASS, 0 FAIL, 0 PARTIAL, 0 UNSUPPORTED, 0 BLOCKED** (`REFERENCE_RESULTS.json`).

PASS means the published records are intact and internally consistent. It does not re-run the experiments and is not a third-party review: the seals, ledger, verifiers and this script all come from CAIN-42.

**Correction, 2026-12-07:** kit 1 counted skipped verifiers as passes, did not check seal signatures and did not fail on a root mismatch. Kit 2 fixes this. The earlier results are superseded.

