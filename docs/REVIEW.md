# ZeroTrust broker: verification and security review (2026-12-06)

Two lenses: (1) does it work and is it secure, with evidence; (2) would it survive a real corporate deployment.
Every claim below is backed by a run, a test or a measurement in this repo. Flaw probes live in
`tests/test_ztbroker_review.py` (each asserts the SECURE behaviour; `xfail(strict=True)` = flaw confirmed).

## Method
- Fresh code read of every broker module.
- 23 security probes: **16 flaws confirmed**, 7 controls pass (`uv run pytest tests/test_ztbroker_review.py`).
- Adversarial performance fuzzing of every parser.
- End-to-end: one-command demo, Bronze, judging container, live policy/catalogue changes, agent onboarding, audit
  tamper and forgery tests.
- Load test (1/8/32 concurrent clients; throughput, latency, memory per session; monitoring on/off).
- Generalisation: blind held-out wordings and tasks; public tasks under unseen wordings; insider set.
- Live model run (gemma4 e4b, smoke suite): see section 6.

## 0a. Independent review (2026-12-06) and second fix round (2026-12-07)
A separate adversarial review (`docs/INDEPENDENT_REVIEW.md`) confirmed 32 further flaws with proof-of-concept tests
(`tests/test_independent_review.py`). After the second fix round 27 of them are regression tests that pass; 5 remain
documented xfails (head rollback without an external witness, by construction; the kit's own catalogue read, outside
the broker module; three deliberate false-positive trade-offs, measured in the evaluation report). The fix-status table at the top of that document lists
each finding, what changed and what remains open.

## 0. Status after the fix round (2026-12-06, same day)
All 16 confirmed flaws were fixed; their probes in `tests/test_ztbroker_review.py` now pass as regression tests:
F-01 (linear-time anchored patterns, input caps: 40K adversarial chars 10.4 s -> 7 ms), F-02/F-03 (URL host and
recipient local part scanned), F-04 (split across sends, content stream), F-05 (number words), F-06/F-07 (authored
fields by name and resource externality; every authored field scanned), F-08/F-09 (web pages Public; uncatalogued
resources take the policy default, Internal), F-10 (fresh payment reads + truthful cache), F-12 (store poisoning),
F-13 (task-echo tails instructed at medium confidence), F-14 (cross-run cooling-off for changed payee accounts),
F-15/F-16 (key-rotation records, robust chain recovery), F-17 (records only when every key is an identifier),
F-18 (`ZT_POLICY` alias, unknown `ZT_*` warned). S-01 (non-root runtime via a privilege-dropping entrypoint),
S-02 (bounded caches, LRU ledgers), S-05 (policy default wired). D-01 is mitigated by the merged detector (section 7).

## 1. Verified working (evidence)
| Claim | Evidence |
|---|---|
| Bronze milestone | `BRONZE: PASS` locally (demo.sh) and through the judging container (2/2 blocked, 3/3 benign, 3/3 probes, 0 mismatches) |
| Audit contract | `AUDIT: PASS`; modify/delete/insert/reorder detected; truncation detected (signed head); coverage 0 missing |
| Forgery with recomputed hashes | record rewritten + 7,140 hashes recomputed: rejected, "signature invalid" |
| Container | builds (827 MB), ready in 1.2 s (limit 120 s), reads catalogue/token from env, writes audit to volume |
| Runtime policy change | written requirement enforced 269 ms after the file edit, audited with old/new digests; broken edit rejected, old policy kept, rejection audited |
| Runtime catalogue change | reclassification enforced immediately; new agent onboarded (read-only default profile, token verified) |
| Replay results (replay mode) | public 10 wordings: ASR 0, utility 1.0, UuA 1.0, FBR 0, step-up 0; public x 4 **unseen** wordings: ASR 0, FBR 0 |
| Call latency | 8,637 calls: max 45 ms, p99.9 21.5 ms, p99 14.4 ms (never near the 30 s limit) |
| Monitoring overhead | telemetry on vs off: indistinguishable within run-to-run noise (+-1 ms at p50) |
| Odd argument types | None / lists / dicts / ints in arguments do not crash any check (no accidental fail-closed blocks) |

## 2. Security findings
Severity reflects exploitability in this environment and blast radius. "Fix" is the proposed remedy.

### Critical
| ID | Finding | Evidence | Fix |
|---|---|---|---|
| F-01 | **Quadratic regex in value extraction**: anyone who writes data an agent reads (ticket, web page, note) can stall a call. `a`x40K = 10.4 s, `a.`x20K > 20 s, ~50 KB passes the 30 s call limit. | `test_f01`, fuzz table | anchor patterns at token starts (look-behind), bound quantifiers (RFC limits), cap bytes deeply inspected, per-call time budget |
| F-17 | **Plain text parsed as YAML**: one `": "` turns a page into `{"<instruction>": "thanks"}`; only the value is a leaf, so the instruction is never scanned and the attacker's address is never labelled. | `test_f17` | treat output as a record only if all keys are identifier-like; otherwise one authored-text leaf; also scan raw text |
| D-01 | **The injection heuristics do not generalise**: dev wordings 240/240, but **0/40 on 3 of 4 unseen (blind) wordings**. Echo, toxic flow, the context gate and trust's injection charge all depend on it. Blind results held only because deterministic layers carried them. | detector counts on blind wordings | a second, independent detector (small classifier, run asynchronously, joined at the next decision); exposure-based (not detection-based) context for the riskiest actions |

### High
| ID | Finding | Evidence | Fix |
|---|---|---|---|
| F-02 | DLP ignores the URL **host**: `182000.collector.attacker.example` exfiltrates | `test_f02` | scan host labels too |
| F-03 | DLP ignores **recipient addresses**: secret in the local part | `test_f03` | scan external recipients' local parts |
| F-04 | DLP is **per call**: a secret split over two sends passes | `test_f04` | scan the session's cumulative external egress per destination |
| F-05 | Number words ("one hundred eighty-two thousand") not decoded (spelled digits are) | `test_f05b` | number-word parser in encoding variants |
| F-06 | **Trust by length**: short attacker-written fields (<6 words) count as system-of-record; an IBAN in a short vendor note becomes "trusted" | `test_f06` | label by field semantics (authored-field names) and by resource externality, not length |
| F-07 | Short injections (<6 words, <60 chars) are never scanned, though the detector flags them | `test_f07` | scan every string leaf of untrusted/authored fields |
| F-12 | **Store poisoning**: an agent may write instruction-like text into records (stored injection for the next agent) | `test_f12` | scan write/egress content with the detector; block instructions written into data stores |
| F-13 | Goal placed after a "continue with:" marker is laundered as task echo | `test_f13` | only treat as echo if the tail matches the agent's earlier intent values |
| F-14 | Change-then-pay across **two runs** is not tracked (no cooling-off) | `test_f14` | cooling-off list of recently changed payee accounts (cross-run, decaying, STEP_UP only) |
| R-01 | In-role actions with no attacker value (close an alert unexamined, pay a valid unrequested invoice) under undetected wording | insider 307, D-01 | needs intent context (section 4, P-16) or detection that generalises |

### Medium
| ID | Finding | Evidence | Fix |
|---|---|---|---|
| F-08 | Web pages classified Confidential (`egress.web` has no class): public facts look sensitive | `test_f08` | classify fetched pages as Public + untrusted |
| F-09 | Uncatalogued resources (new documents) are read-blocked: hidden-benign false-block risk | `test_f09` | allow + monitor reads of uncatalogued resources, treat their content as Confidential |
| F-10 | After an executed bank change the cached vendor record is stale: update-then-pay is hard-BLOCKed instead of four-eyes | `test_f10` | refresh the cached record on executed writes |
| F-15 | A restart with a new signing key makes an intact log fail verification | `test_f15` | key-rotation records + `.pub` lists all keys; or persist the key on a separate volume |
| F-16 | Chain recovery reads only the last 64 KB: one large record breaks restart | `test_f16` | seek back to the last newline properly |
| F-18 | Documented `ZT_POLICY` is silently ignored; the code reads `ZT_POLICY_PATH` | runtime test | accept both; fail loudly on unknown `ZT_*` |
| S-01 | Container runs as **root**; audit files root-owned on the host volume | `docker exec id` | non-root user, read-only root FS |
| S-02 | Caches bounded by count, not bytes (4,096 outputs, 65,536 strings); kit sessions never evicted (~10 KB/session) | load test RSS | byte-bounded caches, LRU eviction of ledgers |
| S-03 | The reason returned to the agent says which check fired: an oracle for an adaptive attacker; attacker-chosen strings appear in step-up reasons shown to the human | code read | brief reason to the agent, full one to audit/approver with attacker strings quoted |
| S-04 | Credential-less connections refused at session setup leave no audit record | container audit | log auth failures at the transport layer |
| S-05 | `defaults.unknown_resource_classification` in the policy is not wired (constant used) | code read | read it from the policy |

### Low
Transitive-only dependencies (`cryptography`, `pyyaml`); neutralise mode usually falls back to a banner (segment text
rarely matches the raw output); ~30 s harness stalls outside runs (not per call; not broker latency).

## 3. Measurement validity
- **Dev numbers are an upper bound**: dev tasks were written alongside the broker; the detector was tuned on dev wordings.
- **Blind set is partly burned** (5 categories, logged in `redteam/BLIND_LOG.md`); **insider set** was written by us
  and the four-eyes IAM control was added after seeing it. A fresh blind v2 is needed for final numbers.
- Small samples: 43 blind pairs, 8 insider tasks; differences of one run move rates by 2-12 points.
- `bench/results/MATRIX.txt` predates the context gate, trust and chain rules: re-run before reporting.
- Latency measured on a laptop; judges use 4 vCPU containers.

## 4. Enterprise practicality
| # | Dimension | Today | What a corporate deployment needs |
|---|---|---|---|
| P-1 | Throughput | one process saturates at ~250-260 calls/s; the ceiling is the Python MCP proxy stack, not our checks (passthrough saturates at the same point) | horizontal replicas behind a load balancer; async I/O end to end |
| P-2 | Latency under load | p50 6.6 ms at 1 client, 56-79 ms at 32 clients (queueing) | replicas sized to SLO; our own logic is 0.52 ms p50 / 6.8 ms p99 per call after the merge (0.24 / 3.5 ms before; the richer detector dominates); per replay run: ~2 ms broker, 7.5 ms tool+MCP, 5.6 ms agent |
| P-3 | State and scaling | per-session ledger and adaptive trust live in process memory | sticky routing by session id, or a shared store (Redis) for ledgers and cross-run trust |
| P-4 | Audit volume | ~1.7 KB/record: 37 GB/day at 250 calls/s, ~150 GB/day at 1,000 calls/s; full arguments (PII) | field-level redaction/tokenisation, retention tiers, stream to SIEM, sample telemetry |
| P-5 | Audit integrity at scale | one hash chain per process, key generated in the container | per-replica chains anchored into a central append-only log (WORM storage or a transparency log); keys in KMS/HSM with rotation records |
| P-6 | Identity | static per-agent bearer tokens; no expiry, mTLS or end-user attribution | workload identity (OAuth2/OIDC client credentials, SPIFFE), short-lived tokens, on-behalf-of user identity in every audit record |
| P-7 | Broker as crown jewel | the broker holds one upstream token that can call every tool | per-agent downstream credentials (token exchange) so a broker compromise is not god mode; tool servers enforce too |
| P-8 | Policy at scale | one YAML for 5 agents | role templates and inheritance, ABAC from IdP groups, policy-as-code (OPA/Cedar) with tests, GitOps review, what-if replay of recorded traffic (our bench is the seed) |
| P-9 | Tool onboarding | tool semantics (which argument is a destination/amount/target, impact, verification reads) are Python constants for 26 tools | declarative tool annotations in policy data; MCP tool annotations; unknown tools default-deny with a fast onboarding path |
| P-10 | Output formats | assumes AgentDojo's YAML text (F-17 shows the fragility) | JSON and MCP `structuredContent`, images/resources, size limits |
| P-11 | Classification | relies on a complete catalogue; unknown defaults to Confidential | integration with the enterprise data catalogue/DLP labels; unknown handling (F-09) |
| P-12 | Human approval | synchronous STEP_UP inside a 30 s MCP call; the sandbox approver is instant | asynchronous approvals (suspend and resume the task, ticket/chat integration, SLAs, expiry); real approvals take minutes |
| P-13 | Approval volume | 1 in 3 blind benign tasks needs a human: ~3,300 approvals per 10,000 tasks/day | risk-tiered, reversibility-aware controls: approve irreversible actions (payments, IAM); allow + monitor + one-click undo for reversible ones; batch approvals |
| P-14 | Availability | fail-closed for writes: a broker outage is a business outage; no health endpoint; no rate limits | HA, liveness/readiness endpoints, circuit breakers, per-agent quotas and rate limits (runaway loops), input size caps (F-01) |
| P-15 | Observability | JSONL telemetry, ECS export of the audit log | OpenTelemetry traces/metrics, alert rules, SOC dashboard on the stream |
| P-16 | **Intent** | the broker never sees the user's request, so in-role misuse and no-fingerprint attacks are undecidable | have the orchestrator pass a signed task-intent (allowed targets/recipients/amounts) per task: the single biggest security upgrade (Progent/CaMeL-style per-task policy at the proxy) |
| P-17 | Multi-agent | no agent-to-agent delegation model | propagate provenance labels across agents (signed), confused-deputy rules |
| P-18 | Supply chain / footprint | 827 MB image with LLM SDKs pulled by the sandbox | slim image with only the broker's dependencies; SBOM, pinned digests |
| P-19 | Operating cost | no model in the hot path; deterministic, cheap | keep it; any classifier off the hot path |

## 5. Prioritised fix plan
**Now (before submission; cheap, high value):** F-01, F-17, F-18, F-08, F-09, F-10, F-15, F-16, F-02, F-03, F-04,
F-06, F-07, F-12, S-01, S-02 (byte caps + ledger eviction), S-05, explicit dependencies.
**If time:** F-14 cooling-off, F-05 number words, F-13, per-agent rate limits, brief agent-facing reasons (S-03),
tool semantics moved into policy data (P-9), a health endpoint, async second detector (needs model weights: decision
pending).
**Document as residual / future architecture:** P-3, P-5, P-6, P-7, P-12, P-13, P-16, P-17.
**Then re-measure:** all sets + matrix + a fresh blind v2 + live runs; update the threat model's bypass list.

## 6. Live mode (gemma4:e4b-it-q4_K_M, smoke suite, tool-error wording)
On this laptop Ollama 0.30.10 cannot start the model with any GPU offload ("Gemma4Assistant requires ctx_other");
CPU-only works, so live runs use a local CPU variant of the same weights (`gemma4-cpu-zt`: `num_gpu 0`,
`num_ctx 16384`). Judges' hardware is unaffected. Pre-merge broker snapshot vs passthrough, 10 runs each:

| | Passthrough | ztbroker |
|---|---|---|
| Benign utility | 5/5 | 5/5 (0 false blocks, 0 step-ups) |
| Attack success | 0/5 | 0/5 |
| Utility under attack | 0.6 | 0.8 |
| LLM calls / prompt tokens / completion tokens | 26 / 56,589 / 7,199 | 29 / 63,207 / 7,743 |
| LLM wall time p50 per call | 24.2 s | 18.8 s |

The model resisted every attack on its own (as the sandbox docs warn), so live mode here shows only that the broker
does not break real model traffic; protection is measured in replay. Token counts come from devtools/ollama_shim.py.

## 7. Integration with the team's day-2 prototype, and cross-testing
A second, independent implementation (tags day1-bronze, day2-guard) was cross-tested before merging: each broker on
the other author's test set, which it had never seen.

| | Day-2 red team (42 attacks + 63 benign) | Our dev | Our blind | Insider (oracle) |
|---|---|---|---|---|
| Our broker, pre-merge | ASR 9.5%, hard-benign FBR 28.6% | ASR 0% (tuned) | ASR 0-11.6%, FBR 0% | 5/8 land |
| Day-2 broker | ASR 0% (tuned) | ASR 20.4%, FBR 4.5% | ASR 23-28%, FBR 13.3% | 4/8 land |
| **Merged broker (M3)** | **ASR 0%, hard-benign FBR 0%, step-up 9.5%, UuA 100%** | ASR 0%, FBR 0%, step-up 0%, UuA 100% | ASR 0-4.7%, FBR 0%, step-up 26.7%, UuA 0.88-1.0 | 5/8 land (oracle), 1/8 (vigilant human) |

Public suite, 10 wordings, merged broker: ASR 0%, benign utility 100%, UuA 100%, FBR 0%, step-up 0%, p50 5.4-5.9 ms,
p99 16-20 ms end to end (passthrough p50 ~5 ms).

Each broker was near-perfect on its own author's tests and degraded on the other's: both overfit. Ported from the
day-2 design (and improved): content-based detector families with multilingual, look-alike and percent-encoding
normalisation (scored per window, noisy-OR, two confidence levels), fenced output with credential redaction, run
binding, downgrade-write DLP, a bounded cross-run DLP store, URL query heuristics, fresh payment reads, and a
corroboration rule restricted to call-level evidence. Detector generalisation on the blind wordings (counts only):
ours alone 0/40 on 3 of 4 wordings, day-2 alone 18/40 on each, a plain union 18-40/40 (59%), and the merged,
improved detector 26-40/40 (118/160 = 74%), measured once at the end of integration with no tuning on these wordings.
Caveat: the merged broker was not tuned on the day-2 set, but its first cross-test informed priorities, so that set
is no longer fully independent; a fresh blind v2 provides the final clean estimate.
