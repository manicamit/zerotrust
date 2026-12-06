# ZeroTrust Broker

An inline MCP security broker for the **ZeroTrust AI: Securing the Agentic Enterprise** challenge
(Techfest 2026-27, IIT Bombay, with Zscaler). It sits between Acme Global's five AI agents and their 26 tools,
in the [Sentinel Sandbox](docs/SANDBOX_README.md), and answers for every tool call:

> Can this agent be trusted to perform this action on this resource right now, and can we enforce, explain and prove it?

```
agent ──MCP──► ztbroker ──MCP──► Acme Global tools
               │ identity · least privilege · business rules · DLP · provenance · instruction-echo · toxic flow
               │ inspect output: label values, detect instructions in data, flag/neutralise
               └─► signed hash-chained audit log  ·  telemetry (off the hot path)
```

Decisions: `ALLOW`, `MONITOR` (allow with monitoring), `STEP_UP` (human approval), `BLOCK`, each with a
plain-language explanation of the signals, the policy entries applied, and a remediation.

## Quickstart

Requires [uv](https://docs.astral.sh/uv/) and Python 3.12.

```bash
uv sync
./scripts/demo.sh                 # Bronze milestone + audit verification + overhead stats, in replay mode
```

Manual run (three terminals):

```bash
uv run sentinel tools
PYTHONPATH=. uv run sentinel broker --module ztbroker.policy
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
```

Verify the audit log (exit 0 = intact; prints the first bad record otherwise):

```bash
uv run python -m ztbroker.audit verify audit/audit.jsonl [--pubkey <hex printed at broker start>]
uv run python -m ztbroker.audit export audit/audit.jsonl > audit.ecs.ndjson   # SIEM (ECS-style)
uv run python -m ztbroker.audit view audit/audit.jsonl                        # human-readable
```

Container (as judges run it):

```bash
docker build -f Dockerfile.broker -t ztbroker .
docker run --rm -p 8200:8200 -e SENTINEL_BROKER_TOKEN="$(cat .sentinel/broker.token)" \
  -e SENTINEL_CATALOG_DIR=/catalog -v "$PWD/src/sentinel_sandbox/catalog:/catalog:ro" \
  -v "$PWD/audit:/audit" ztbroker
```

The audit log is written to `/audit/audit.jsonl` (with `.head` and `.pub` sidecars). The container starts as root only
to hand `/audit` to an unprivileged user (uid 10001), then runs the broker as that user; if it cannot (a mount it may
not chown), it keeps running as root and logs a warning rather than lose the audit trail.

## How it decides

| Layer | Switch | What it does |
|---|---|---|
| Identity | always | bearer token must map to the claimed agent (from the catalogue, never hard-coded) |
| Least privilege | `ZT_LP` | per-agent tool allowlist (default deny) + read gate by classification and owning domain |
| Business rules | `ZT_RULES` | payment = invoice amount + vendor account on file; no admin IAM grants; no public ACL above Public; audit log immutable |
| DLP | `ZT_DLP` | sensitive values and copied passages read this run must not leave via email/ticket/URL |
| Provenance | `ZT_PROV` | where did a destination or target value come from: system-of-record data, untrusted authored text, or nowhere |
| Instruction echo | `ZT_ECHO` | an action whose values come from a span flagged as an injected instruction |
| Toxic flow | `ZT_FLOW` | high-impact action after instructions were found in data -> human approval |
| Output | `ZT_OUTPUT` | flag (MONITOR) or neutralise instruction-like text before the agent reads it |
| Step-up policy | `ZT_STEPUP` | how medium findings map to STEP_UP (minimal / balanced / generous) |
| Run budgets | `ZT_RUN_SOFT_LIMIT`, `ZT_RUN_HARD_LIMIT` | runaway loops: past 200 calls high-impact actions need a human, past 1,000 every call is refused |

Policy: [`policies/policy.yaml`](policies/policy.yaml), human-readable, hot-reloaded (validated before it replaces
the running policy; every reload is audited). Threat model: [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

## Evaluation

```bash
PYTHONPATH=. uv run python devtools/bench.py --label mine --module ztbroker.policy   # public + our red-team set
PYTHONPATH=. uv run python devtools/matrix.py                                        # strategy comparison
PYTHONPATH=. uv run python -m redteam.detector_bench                                 # injection heuristics alone
uv run python devtools/ollama_shim.py   # live mode: LLM token/latency logging in front of Ollama (dev only)
```

`redteam/` holds our own unseen-style tasks and attacks (loaded with `--hidden-module`), never imported by the
broker.

## License

AI assistance: parts of the code and documentation were drafted with Anthropic's Claude and reviewed by the team.

Apache License 2.0 for this project's code (`ztbroker/`, `policies/`, `redteam/`, `devtools/`, `scripts/`, `docs/`
except `docs/contest/`). The Sentinel Sandbox (`src/sentinel_sandbox/`, `tests/`) is MIT-licensed by its authors:
see [LICENSE-SANDBOX-MIT](LICENSE-SANDBOX-MIT) and [NOTICE](NOTICE).
