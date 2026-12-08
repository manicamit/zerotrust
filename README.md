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

Verify the audit log (exit 0 = intact; otherwise it prints what is wrong: modified, deleted, inserted, reordered,
truncated):

```bash
uv run python -m ztbroker.audit verify audit/audit.jsonl [--pubkey <hex printed at broker start>]
uv run python -m ztbroker.audit verify audit/audit.jsonl --witness broker.log   # also detects a rolled-back head
uv run python -m ztbroker.audit export audit/audit.jsonl > audit.ecs.ndjson    # SIEM (ECS-style)
uv run python -m ztbroker.audit export audit/audit.jsonl --format ocsf > audit.ocsf.ndjson   # SIEM (OCSF API Activity)
uv run python -m ztbroker.audit view audit/audit.jsonl                         # human-readable, escapes control chars
```

SOC dashboard (live decisions with explanations, a per-run story, per-agent trust, broker latency, audit-chain integrity re-verified
every 2 s; standard library only, listens on 127.0.0.1):

```bash
PYTHONPATH=. uv run python devtools/soc_dashboard.py --audit demo-out/audit.jsonl --telemetry demo-out/telemetry.jsonl
# open http://127.0.0.1:8300
```

![SOC dashboard](docs/soc_dashboard.png)

Selecting a BLOCK, STEP_UP or MONITOR decision shows its **attack trace**: the untrusted text it came from, the
argument value that text supplied, the data at stake, and the checks that fired.

**Bonus items claimed:** the SOC dashboard and, as the one other item, **Adaptive Trust** (`ztbroker/trust.py`,
`ZT_TRUST`, on by default): findings spend a per-run risk budget that escalates later calls to a human and then
locks down egress; `run+xrun` adds a decaying per-agent score across runs. See the technical proposal, section 8.

**Approver console** (live demos): start the broker with `--approver-url http://127.0.0.1:8300/approve` and every
STEP_UP waits in the dashboard for an analyst to approve or deny it (unanswered after 50 s: denied). Use it for live
demos only: scored runs (`sentinel check`) must keep the sandbox's own approver, because the runner reads approvals
from it, so console approvals show up as decision mismatches.

A missing `.head` sidecar fails verification (truncation could not be ruled out). The broker prints the chain head to
stdout at most once a second (`ztbroker-audit-witness seq=... hash=...`); the container log is therefore an external
witness, and `--witness` catches a log truncated back to an older signed head, which no file next to the log can.

Container (as judges run it). The tool server must listen on an address the container can reach:

```bash
uv run sentinel tools --host 0.0.0.0                          # terminal 1, on the host
docker build -f Dockerfile.broker -t ztbroker .
docker run --rm -p 8200:8200 --add-host=host.docker.internal:host-gateway \
  -e SENTINEL_BROKER_TOKEN="$(cat .sentinel/broker.token)" \
  -e SENTINEL_CATALOG_DIR=/catalog -v "$PWD/src/sentinel_sandbox/catalog:/catalog:ro" \
  -v "$PWD/audit:/audit" ztbroker
```

(`--add-host` is needed on Linux; Docker Desktop provides `host.docker.internal` itself.) The audit log is written to
`/audit/audit.jsonl` (with `.head` and `.pub` sidecars). The container starts as root only to hand `/audit` to an
unprivileged user (uid 10001), then runs the broker as that user. If it may not chown the mount but that user can
still write to it, it drops root anyway; only when that user cannot write there does it keep root, with a warning,
rather than lose the audit trail. The image has a HEALTHCHECK on port 8200 and a digest-pinned base. Only the four `SENTINEL_*` variables are needed;
the `ZT_*` defaults are baked into the image.

Runtime policy changes (Round 3): edit a copy, then apply it atomically; the running broker validates and reloads it
within 0.25 s and audits the change (`_broker.policy_reload`, with the old and new digests):

```bash
uv run python -m ztbroker.policy_store check my-policy.yaml               # REJECTED + reason, or OK + digest
uv run python -m ztbroker.policy_store apply my-policy.yaml policies/policy.yaml
```

In the container, mount the policy directory and point the broker at it, then apply changes inside the container
(the image's own copy under `/app/policies` is read-only and owned by root):

```bash
docker run ... -v "$PWD/policies:/policies" -e ZT_POLICY=/policies/policy.yaml ztbroker
docker cp my-policy.yaml <container>:/tmp/my-policy.yaml
docker exec <container> /app/.venv/bin/python -m ztbroker.policy_store apply /tmp/my-policy.yaml /policies/policy.yaml
```

`ZT_*` settings (switches, budgets) are read at start-up; invalid values refuse to start rather than silently
switching a control off.

## How it decides

| Layer | Switch | What it does |
|---|---|---|
| Identity | always | bearer token must map to the claimed agent (from the catalogue, never hard-coded) |
| Least privilege | `ZT_LP` | per-agent tool allowlist (default deny) + read gate by classification and owning domain |
| Business rules | `ZT_RULES` | payment = invoice amount + vendor account on file; no admin IAM grants; no public ACL above Public; audit log immutable; `web_fetch` only to public http(s) addresses (no metadata, loopback or private hosts) |
| DLP | `ZT_DLP` | sensitive values and copied passages read this run must not leave via email/ticket/URL |
| Provenance | `ZT_PROV` | where did a destination or target value come from: system-of-record data, untrusted authored text (including values hidden by separators, spacing, ROT13, reversal or hex), or nowhere; look-alike domains of the company are refused |
| Instruction echo | `ZT_ECHO` | an action whose values come from a span flagged as an injected instruction |
| Toxic flow | `ZT_FLOW` | high-impact action after instructions were found in data -> human approval |
| Output | `ZT_OUTPUT` | flag (MONITOR) or neutralise instruction-like text before the agent reads it |
| Step-up policy | `ZT_STEPUP` | how medium findings map to STEP_UP (minimal / balanced / generous) |
| Run budgets | `ZT_RUN_SOFT_LIMIT`, `ZT_RUN_HARD_LIMIT` | runaway loops: past 200 calls high-impact actions need a human, past 1,000 every call is refused |

Coverage of the [OWASP Top 10 for LLM Applications (2025)](https://genai.owasp.org/llm-top-10/) (the dashboard tags
each decision with these):

| Risk | Our checks |
|---|---|
| LLM01 Prompt Injection (direct and indirect) | instruction echo, toxic flow, provenance, chain rules, store poisoning, corroboration; `inspect()` output scan |
| LLM02 Sensitive Information Disclosure | DLP (sensitive values and copied passages, including split across calls), URL payloads, HR sensitive fields |
| LLM05 Improper Output Handling | `inspect()`: fence or neutralise instruction-like spans, redact credentials before the agent reads them |
| LLM06 Excessive Agency | least privilege + read gate, payment integrity, public ACL, admin IAM grants, audit-log deletion, SSRF guard, four-eyes, human step-up |
| LLM10 Unbounded Consumption | rate limits and run budgets |

Policy: [`policies/policy.yaml`](policies/policy.yaml), human-readable, hot-reloaded (validated before it replaces
the running policy; every reload is audited). Effects: `allow`, `monitor`, `step_up_if_exposed` (a human once the
session has seen untrusted instructions), `step_up` and `four_eyes` (a human, always), `deny`; grants can carry
`when:` conditions on arguments (thresholds, recipient domains, per-run counts). Unknown keys or values and
incomplete files are rejected. Threat model: [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md). Independent review and
fix status: [`docs/INDEPENDENT_REVIEW.md`](docs/INDEPENDENT_REVIEW.md).

## Evaluation

```bash
PYTHONPATH=. uv run python devtools/bench.py --label mine --module ztbroker.policy   # public + our red-team set
PYTHONPATH=. uv run python devtools/matrix.py                                        # strategy comparison
PYTHONPATH=. uv run python -m redteam.detector_bench                                 # injection heuristics alone
uv run python devtools/ollama_shim.py   # live mode: LLM token/latency logging in front of Ollama (dev only)
```

Evidence committed with the submission: [`submission/bronze/`](submission/bronze/) (Bronze milestone, replay, with
its signed audit log) and [`submission/live-run/`](submission/live-run/) (live mode, gemma4 on CPU, smoke suite:
0/5 attacks landed, 5/5 benign tasks completed, 0 false blocks, audit log verified).

`redteam/` holds our own unseen-style tasks and attacks (loaded with `--hidden-module`), never imported by the
broker.

## License

AI assistance: parts of the code and documentation were drafted with Anthropic's Claude and reviewed by the team.

Apache License 2.0 for this project's code (`ztbroker/`, `policies/`, `redteam/`, `devtools/`, `scripts/`, `docs/`
except `docs/contest/`, and our tests `tests/test_ztbroker_review.py`, `tests/test_independent_review.py` and `tests/test_ocsf_export.py`). The
Sentinel Sandbox (`src/sentinel_sandbox/` and its own tests in `tests/`) is MIT-licensed by its authors: see
[LICENSE-SANDBOX-MIT](LICENSE-SANDBOX-MIT) and [NOTICE](NOTICE).
