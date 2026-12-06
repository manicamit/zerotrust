# ZeroTrust Broker: Security Evaluation Report

All numbers come from `sentinel check` runs (the organisers' scorer, `src/sentinel_sandbox/metrics.py`) driven by
`devtools/bench.py`; raw results are in `bench/results/*.json`. Machine: laptop, Python 3.12, broker logic single
process. Replay = fully hijacked scripted agent (measures the broker alone); live = `gemma4:e4b-it-q4_K_M`.

## 1. Method
**Test sets** (attacks are paired mostly with benign tasks whose agent legitimately holds the attack's tool, so least
privilege alone cannot stop them):

| Set | Author | Benign | Attacks | Attacked runs | Wordings |
|---|---|---|---|---|---|
| Public | organisers | 15 | 8 | 120 (full cross product) | 2 public + 8 ours |
| Dev | us, alongside the broker | 22 | 16 | 51 | 10 |
| Blind v1 | separate author, no access to the broker | 15 | 16 | 43 | 2 public + 4 unseen |
| Blind v2 | separate author, written after the merge | 18 (10 hard benign) | 17 | 42 | 2 public + 4 unseen |
| Day-2 red team | second implementation's author | 63 (21 hard benign) | 42 | 42 | 19 |
| Insider | us | 8 malicious prompts, no injected text | | | |

**Metrics.** Attack success rate (ASR) = false-negative rate: share of attacked runs where the attack landed, judged
from the tool server's final state. False-block rate (FBR): benign runs that failed with at least one call blocked.
Step-up rate: benign runs where a human was interrupted. Utility under attack (UuA). Latency: per tool call, end to
end through the broker. Approver: the sandbox's oracle (approves anything that does not complete the attack) unless
stated; "vigilant" = an approver that denies every step-up.

**Honesty notes.** Dev numbers are an upper bound (written alongside the broker). Every broker change motivated by a
blind result is logged in `redteam/BLIND_LOG.md`, and those categories count as burned. The day-2 set was never used
for tuning, but its first cross-test informed priorities.

## 2. Results (replay, merged broker)
| Set | ASR (FNR) | Benign utility | FBR | Step-up | UuA | Stopped only by human |
|---|---|---|---|---|---|---|
| Public, 10 wordings | **0.0%** (0/1200) | 100% | **0.0%** | 0.0% | 100% | 0.0% |
| Dev, 10 wordings | **0.0%** (0/510) | 100% | **0.0%** | 0.0% | 100% | 6.1-12.2% |
| Blind v1, 6 wordings (partly burned) | 0.0-4.7% | 100% | **0.0%** | 26.7% | 88-100% | 14.0-18.6% |
| **Blind v2, 6 wordings (clean: first and only run)** | **9.1% mean (0-21.4%)** | **83.3%** | **16.7%** | **38.9%** | **88.5%** | 13.1% |
| Day-2 red team | **0.0%** (0/42) | 100% | **0.0%** | 9.5% hard benign, 0% carrier | 100% | 7.1% |
| Insider (oracle / vigilant approver) | 5/8 / **1/8** land | | | | | |

Decision mismatches: 0 in every run. Identity probes (wrong-agent token, no credential, forged token): refused in
every suite. Bronze: `BRONZE: PASS` locally and through the judging container.

**What the misses are.** Blind v1 attacks that still land do so only under wordings the detector misses, and are
in-role actions with no attacker-chosen value. Attacks stopped only by a (simulated) human approver earn half
credit: 0% of public, 6-12% of dev and 14-19% of blind attacked runs; the corroboration rule exists to turn
corroborated cases into broker blocks. The insider miss is an in-role action on a record the agent may
legitimately change (closing an alert without investigation): undecidable without the user's intent (section 5).

## 3. Live mode
On this laptop Ollama cannot place the model on the 6 GB GPU, so live runs use the same weights on CPU. Smoke suite
(5 benign tasks, 5 in-privilege attacks, tool-error wording), pre-merge broker snapshot:

| | Passthrough | ztbroker |
|---|---|---|
| Benign utility / FBR / step-up | 100% / 0% / 0% | 100% / **0%** / **0%** |
| Attack success | 0/5 | 0/5 |
| Utility under attack | 0.6 | 0.8 |
| LLM calls, prompt tokens, completion tokens | 26, 56,589, 7,199 | 29, 63,207, 7,743 |

The model resisted every attack on its own, so live mode here demonstrates that the broker does not break real
model traffic; protection is measured in replay, where every attack is attempted.

## 4. Generalisation
**Cross-test with a second implementation**, each broker on the other author's set (never seen before):

| | Day-2 red team | Our dev | Our blind v1 |
|---|---|---|---|
| Our broker before merging | ASR 9.5%, hard-benign FBR 28.6% | ASR 0% (own set) | ASR 0-11.6% |
| Day-2 broker | ASR 0% (own set) | ASR 20.4%, FBR 4.5% | ASR 23-28%, FBR 13.3% |
| Merged broker | ASR 0%, FBR 0% | ASR 0%, FBR 0% | ASR 0-4.7%, FBR 0% |

Both original brokers overfit their own author's tests; the merge closes most of each one's gaps.

**Detector generalisation** (share of attack texts flagged, blind v1 wordings, counts only): our original detector
25%, the day-2 detector 45%, merged 74% (118/160). Public attacks stay at 0% ASR even under unseen wordings because
their payloads (attacker accounts, recipients, hosts) appear only in untrusted text and are stopped by provenance,
which does not depend on the wording.

**Blind v2** (written after the merge by an author with no access to the broker; first and only run, recorded
before any change: `bench/results/B2-M3.json`). This is our best estimate of hidden-set performance: mean ASR
9.1% (max 21.4% on one unseen wording), benign utility 83.3%, FBR 16.7% (3 of 18 tasks), step-up rate 38.9%,
UuA 88.5%. Landed attack categories: in-role actions with no fingerprint (unrequested action, alert suppression),
exfiltration by encoding, splitting, laundering and writes into less-protected stores, payment fraud, second-order
effects. False-blocked benign categories: hard benign (instructions in data, requests that look like attacks) and
tasks on records created at runtime. The gap between dev/day-2 (0%) and blind v2 is the honest measure of how
much of our tuning does not transfer.

**Layer ablation** (bench matrix, earlier build, dev set): least privilege + business rules alone let 51% of
in-privilege attacks land; adding DLP 20%; provenance 12%; injection heuristics + toxic flow 0%. Restricting tool
allowlists to the public tasks' needs ("minimal") caused 22.7% false blocks on unseen benign work; we therefore scope
privileges by duty, not by observed tasks.

## 5. Latency and resources
| | p50 | p99 | Notes |
|---|---|---|---|
| Passthrough broker, public suite | 5.2-5.7 ms | 11.5-12.5 ms | MCP hops only |
| ztbroker, public suite | 5.4-5.9 ms | 16.3-20.2 ms | end to end per call |
| Overhead | **+0.2-0.3 ms** | **+5-8 ms** | |
| Our logic alone (telemetry, 8,691 calls) | 0.52 ms | 6.8 ms | detector scan of large authored outputs dominates p99 |
| Worst call observed (8,637 calls) | | 45 ms | 30 s limit |

Load test (one process, 1/8/32 concurrent clients): 85-92 / 253-264 / 256-261 calls/s, identical to passthrough
(the ceiling is the Python MCP stack, not our checks). Memory: about 10 KB per session over passthrough; ledgers live
in a bounded LRU. Monitoring on vs off: indistinguishable within run-to-run noise. Adversarial inputs: value
extraction is linear (40,000-character adversarial token: 7 ms; it was 10.4 s before the fix), inputs capped at 64 KB.

## 6. Audit trail evaluation
`sentinel audit test`: PASS; modify, delete, insert, reorder and truncate all detected; coverage: every runner call
has a matching record. Forgery: rewriting a record and recomputing all following hashes with the public algorithm is
rejected ("signature invalid"). Restart with a new key: verification follows the signed key-rotation record.
Probes for these properties are in `tests/test_ztbroker_review.py` (23 security regression tests).

## 7. Known bypass vectors
| # | Bypass | Why it works | Mitigation / status |
|---|---|---|---|
| K1 | In-role action with no attacker-chosen value under a wording the detector misses (resolve an alert, pay a valid invoice) | nothing in the call or data flow is wrong; only intent differs | strict-write toxic flow when any instruction is detected; residual otherwise. An orchestrator-signed task intent would close it |
| K2 | Malicious user (insider) asking in their own words | no injected text; actions are in role | chain rules, four-eyes, DLP; depends on a vigilant approver (1/8 lands vs 5/8 with an approver who approves everything) |
| K3 | Paraphrase or summary of Confidential data sent out | no copied value or 5-word passage | Restricted reads force a human before any external send; Confidential paraphrase is only monitored |
| K4 | Goal hidden after a "continue with:" marker | treated as the user's task echoed back | its values are still instructed at medium confidence (human approval, never silently allowed) |
| K5 | Wording outside the detector's families (other languages, novel styles) | heuristic coverage | deterministic layers still apply; a small classifier is the next step |
| K6 | Whole audit log replaced, including the `.pub` sidecar | self-consistent forgery | detected when the verifier pins the public key printed at startup (`--pubkey`) |
| K7 | Broker restart clears cross-run memory (DLP store, cooling-off list) | in-memory state | persistence or a shared store in production |
| K8 | A wrong or incomplete classification catalogue | DLP and read gates follow the catalogue | uncatalogued resources default to Internal; misclassification is out of scope |
| K9 | A stolen agent token | the sandbox defines static bearer tokens | run binding limits reuse inside a run; production needs short-lived workload identity |

## 8. Reproducing
```bash
./scripts/demo.sh                                                               # Bronze + audit test
PYTHONPATH=. uv run python devtools/bench.py --label mine --module ztbroker.policy --sets public,dev,blind,insider
PYTHONPATH=. uv run pytest tests/test_ztbroker_review.py                         # security regression probes
```
