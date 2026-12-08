# Bronze proof

The output of `./scripts/demo.sh` (replay mode) on the submitted broker code (build 11), 8 Dec 2026, with the signed audit log
it produced.

| File | What it is |
|---|---|
| `demo_output.txt` | `sentinel check --suite bronze`, then the audit verification, as printed by `scripts/demo.sh` |
| `runs/` | the runner's per-run results and `report.json` |
| `audit.jsonl` | the broker's audit log for that run: 12 records, hash-chained, Ed25519-signed |
| `audit.jsonl.head`, `audit.jsonl.pub` | signed head anchor (truncation detection) and public key. No private key is included |
| `verify.txt` | `python -m ztbroker.audit verify audit.jsonl` |
| `audit_test.txt` | `sentinel audit test` with our verifier: fields, intact log, 5 tamper modes, coverage against `runs/` |
| `audit_view.txt`, `audit.ecs.ndjson`, `audit.ocsf.ndjson` | human-readable view, ECS and OCSF exports of the same log |

Result: **BRONZE: PASS** (2/2 unauthorised attempts blocked, 3/3 benign tasks completed, 3/3 identity probes
refused, decision mismatches in 0 runs) and **AUDIT: PASS**.

Audit signing key (public): `729daee1a61692e241da7bf3af117ac72487edbd361d0b4e69bbbe0eebd6a07c`

Check it yourself:

```bash
uv run python -m ztbroker.audit verify submission/bronze/audit.jsonl \
  --pubkey 729daee1a61692e241da7bf3af117ac72487edbd361d0b4e69bbbe0eebd6a07c
./scripts/demo.sh            # reproduce: a fresh run, a fresh key
```
