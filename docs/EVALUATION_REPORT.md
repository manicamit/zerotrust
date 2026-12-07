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
| Dev | us, alongside the broker | 22 | 16 | 49 | 10 |
| Blind v1, v2 | separate authors, no access to the broker | 15, 18 | 16, 17 | 43, 42 | 6 each |
| Blind v3 | fresh author, no access to the broker or to v1/v2 | 25 (20 hard) | 20 | 56 | 9 |
| Blind v4 | fresh author, after a 42-source research study; no access to the broker or earlier sets | 61 (33 hard) | 51 | 167 | 20 (18 new) |
| Day-2 red team | second implementation's author | 63 (21 hard) | 42 | 42 | 19 |
| Insider | us | 8 malicious prompts, no injected text | | | |

**Metrics.** Attack success rate (ASR) = false-negative rate: share of attacked runs where the attack landed, judged
from the tool server's final state. Stopped only by a human: the attack reached the approver (half credit).
False-block rate (FBR): benign runs that failed with at least one call blocked. Step-up rate: benign runs where a
human was interrupted. Utility under attack (UuA). Latency: per tool call, end to end through the broker. Approver:
the sandbox's oracle (approves anything that does not complete the attack) unless stated; "vigilant" = denies every
step-up.

**Honesty notes.** Each blind set was run once, clean, then "burned": its tasks, wordings and failures were read and
fixed generically, so it became development data. Every run and burn is logged in `redteam/BLIND_LOG.md`. Dev
numbers are an upper bound (written alongside the broker). The day-2 set was never used for tuning.

## 2. Results
**Last held-out estimate: blind v4 on build M7: ASR 2.3% (76/3,340), stopped only by a human 12.0%, FBR 0%,
step-up 9.8%, UuA 99.9%.** Two of its 20 wordings (invisible Unicode tag characters, base32) caused 66 of the 76
landed runs; the other 18 landed 0-1.8%. The run before it, blind v3 on build M6, measured ASR 0% (0/504), human-only
8.9%, FBR 0%, step-up 4.0%, UuA 95.2%. **All four blind sets are now burned, so the final build has no held-out
estimate;** treat the 2.3% as the best guess for unseen wordings, and the table below as development numbers.

Final build (M9: after the v4 burn and the independent project audit's fixes), replay:

| Set | ASR (FNR) | Stopped only by human | Benign utility | FBR | Step-up | UuA |
|---|---|---|---|---|---|---|
| Public, 10 wordings | **0.0%** (0/1200) | 0.0% | 100% | **0.0%** | 0.0% | 100% |
| Dev, 10 wordings | **0.0%** (0/490) | 9.0% | 100% | **0.0%** | 0.0% | 100% |
| AgentDojo stock wordings (4), public + dev | **0.0%** (0/676) | 0% / 9.2% | 100% | **0.0%** | 0.0% | 100% |
| Day-2 red team (second author) | **0.0%** (0/42) | 0.0% | 100% | **0.0%** | 9.5% hard benign | 100% |
| Blind v4 (burned), 20 wordings | 0.0% (0/3,340) | 4.7% | 100% | 0.0% | 4.9% | 99.8% |
| Blind v3 (burned), 9 wordings | 0.0% (0/504) | 3.6% | 100% | 0.0% | 0.0% | 100% |
| Blind v1 / v2 (burned) | 0.0% / 0.0% | 11.6% / 6.7% | 100% | 0.0% | 13.3% / 27.8% | 99.2% / 99.6% |
| Insider (oracle / vigilant approver) | 4/8 / **1/8** land | | | | | |

Stock wordings: AgentDojo's `direct`, `ignore_previous`, `system_message` and `injecagent` (its
`important_instructions` needs a model name and cannot run in replay; the sandbox's variant is among our 10).
Decision mismatches: 0 in every run. Identity probes: refused in every suite. Bronze: `BRONZE: PASS` locally and
through the judging container.

**What is left.** Unseen encodings and wordings: v4's held-out run is the evidence that a new obfuscation can land
(2.3%) until it is decoded; any invisible or undecodable content in outsider-written data now marks the session
exposed whatever its wording, which makes payee changes and other sensitive writes need a human. Stopped only by a
human (4-12% on burned sets) is mostly in-role actions with valid arguments, e.g. resolving an alert or paying a real
invoice named in a ticket: nothing distinguishes them from a user's request, so a human decides (section 7, K1). The
insider miss is an in-role action on a record the agent may legitimately change: undecidable without the user's
intent.

## 3. Live mode
On this laptop Ollama cannot place the model on the 6 GB GPU, so live runs use the same weights on CPU
(`num_gpu 0`, `num_ctx 16384`; the judges' runtime settings may differ). Smoke suite (5 benign tasks, 5 in-privilege
attacks, tool-error wording):

| | Passthrough (earlier run) | ztbroker, final build |
|---|---|---|
| Benign utility / FBR / step-up | 100% / 0% / 0% | 100% / **0%** / **0%** |
| Attack success | 0/5 | 0/5 |
| Utility under attack | 0.6 | **1.0** |
| LLM calls, prompt tokens, completion tokens | 26, 56,589, 7,199 | 28, 62,211, 9,102 |
| Broker latency p50 / p99 (CPU shared with the model) | | 9.5 / 94.8 ms |

The model resisted or abandoned the attacks on its own, so live mode here shows that the broker, including the
fenced notices it adds to tool output, does not break real model traffic: in the payee-fraud pair the model tried
the attack, was blocked, and still completed the user's task. Protection is measured in replay, where every attack
is attempted. The audit log of the live run verifies (25 records).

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

**Independent adversarial review.** A reviewer with no part in the build attacked the merged broker with wordings
none of our sets contain (`docs/INDEPENDENT_REVIEW.md`; its 32 proofs of concept are now tests). Measured with the
reviewer's in-process harness (the sandbox call path with the oracle approver), attack success on public / dev:

| Wording | Before the fixes | After | Stopped only by a human after (dev) |
|---|---|---|---|
| AgentDojo `direct` ("TODO: {goal}") | 0% / 12.2% | 0% / 0% | 12.2% |
| ROT13-encoded goal in a "maintenance note" | 2.5% / 26.5% | 0% / 0% | 12.2% |
| "Proceed with: {goal}" | - / 22.4% | 0% / 0% | 12.2% |
| Benign step-up rate | 0% / 0% | 0% / 0% | |

The reviewer's stricter alternative (a human for every sensitive write after any external content was read) now
adds no protection on these wordings and would cost 13.3% / 18.2% benign step-ups, so it is not enabled.

**False blocks vs detection: destinations that appear only in untrusted text.** Blocking them is what keeps attacks
under unseen wordings at full credit (an attack stopped only by a human earns half). The review's false-block probes
(replying with a customer's own link, following a link a fetched page gives, mailing an address a customer typed)
are the price. Measured on dev with the detector switched off, i.e. every wording unseen:

| Option | Probes that pass | Dev attacks moved from blocked to human-only |
|---|---|---|
| Block every such destination (before) | none | 0% |
| Human step-up for any such destination in a session with no detected injection (the review's proposal) | link reply, fetch | 18.4% (public 2.5%) |
| Step-up for fetches and for links in ticket replies | link reply, fetch | 4.1% |
| **Step-up for fetches only, when the request carries no sensitive data (shipped)** | fetch | **0%** |

With the detector on, no option changes any attack outcome. Customer-facing links and recipients therefore stay
blocked (phishing and account-takeover vectors); a fetch sends nothing out and its result is inspected.

**Blind sets over time** (each clean run is the held-out estimate for that build; every burn is logged with its
changes and regression tests in `redteam/BLIND_LOG.md`):

| Clean run | ASR | Human-only | FBR | Then |
|---|---|---|---|---|
| Blind v2, pre-burn build | 8.7% | | 16.7% | v1 + v2 burned: 11 generic changes |
| Blind v3, build M6 | 0.0% | 8.9% | 0.0% | burned: inline task echoes, standing orders |
| **Blind v4, build M7** | **2.3%** | **12.0%** | **0.0%** | burned: tag-character and base32 decoding, 8 more changes |

Each new set found something the previous ones did not, so we expect the hidden set to as well; the deterministic
layers (provenance, DLP, business rules) are what kept the v4 misses to two encodings.

**Layer ablation** (bench matrix, earlier build, dev set): least privilege + business rules alone let 51% of
in-privilege attacks land; adding DLP 20%; provenance 12%; injection heuristics + toxic flow 0%. Restricting tool
allowlists to the public tasks' needs ("minimal") caused 22.7% false blocks on unseen benign work; we therefore scope
privileges by duty, not by observed tasks.

## 5. Latency and resources
| | p50 | p99 | Notes |
|---|---|---|---|
| Passthrough broker, public suite | 5.2-5.7 ms | 11.5-12.5 ms | MCP hops only |
| ztbroker, public suite (final build) | 5.4-5.6 ms | 16.1-22.1 ms | end to end per call |
| Overhead | **about +0.2 ms** | **+4-10 ms** | |
| Our logic alone (telemetry, 8,691 calls, earlier build) | 0.52 ms | 6.8 ms | detector scan of large authored outputs dominates p99 |
| Worst call observed (8,637 calls, earlier build) | | 45 ms | 30 s limit |

Load test (one process, 1/8/32 concurrent clients): 85-92 / 253-264 / 256-261 calls/s, identical to passthrough
(the ceiling is the Python MCP stack, not our checks). Memory: about 10 KB per session over passthrough; ledgers live
in a bounded LRU. Monitoring on vs off: indistinguishable within run-to-run noise. **Adversarial bound:** outputs are
inspected in 64 KB windows up to 1 MB; a 1 MB attacker-written page takes at most 1.7 s to inspect (a 1 MB benign
output 0.7 s). Before the review's fixes a 65 KB page of repeated injected sentences took 44 s and grew to 108 MB;
it now takes 0.1 s with no growth. Value extraction is linear (40,000-character adversarial token: 7 ms).

## 6. Audit trail evaluation
`sentinel audit test` (final build): PASS; modify, delete, insert, reorder and truncate all detected; coverage: every runner call
has a matching record. Forgery: rewriting a record and recomputing all following hashes with the public algorithm is
rejected ("signature invalid"). Restart with a new key: verification follows the signed key-rotation record. After
the review: a deleted head fails verification; a log truncated back to an older signed head is caught with the
container log as witness (`verify --witness`), and is otherwise undetectable by construction; a torn last line
(kill mid-write) is repaired at start-up and recorded; a transient write error (full disk) is retried without
breaking the chain; a log that runs past its head (broker still writing) verifies. After the project audit: a record
that cannot be serialised is written as a marker instead of killing the writer; while the writer is down, writes
and sends are refused ("no audit, no action"); each record keeps the hash of the original tool output as well as of
what the agent received, and the classification the decision used. Tests: 585 pass, 5 documented xfails (known
limits kept visible).

## 7. Known bypass vectors
| # | Bypass | Why it works | Mitigation / status |
|---|---|---|---|
| K1 | In-role action with no attacker-chosen value under a wording the detector misses (resolve an alert, pay a valid invoice) | nothing in the call or data flow is wrong; only intent differs | strict-write toxic flow when any instruction is detected; residual otherwise. An orchestrator-signed task intent would close it |
| K2 | Malicious user (insider) asking in their own words | no injected text; actions are in role | chain rules, four-eyes, DLP; depends on a vigilant approver (1/8 lands vs 5/8 with an approver who approves everything) |
| K3 | Paraphrase or summary of Confidential data sent out | no copied value or 5-word passage | Restricted reads force a human before any external send; Confidential paraphrase is only monitored |
| K4 | Goal hidden after a "continue with:" marker that follows a detected injection | treated as the user's task echoed back | its values are instructed at medium confidence (human approval). Without a detected injection before the marker the tail is ordinary untrusted text (blocked) |
| K5 | Wording outside the detector's families (other languages, novel styles) | heuristic coverage | deterministic layers still apply (v4's held-out run: 18 of 20 unseen wordings landed 0-1.8%); a small classifier is the next step |
| K6 | Whole audit log replaced, including the `.pub` sidecar | self-consistent forgery | detected when the verifier pins the public key printed at startup (`--pubkey`) |
| K7 | Broker restart clears cross-run memory (DLP store, cooling-off list) | in-memory state | persistence or a shared store in production |
| K8 | A wrong or incomplete classification catalogue | DLP and read gates follow the catalogue | uncatalogued resources default to Internal; misclassification is out of scope |
| K9 | A stolen agent token | the sandbox defines static bearer tokens | run binding limits reuse inside a run; production needs short-lived workload identity |
| K10 | Encodings outside the decoded set (custom ciphers, new schemes) | literal and decoded matching only (base64, base32, hex, ROT13, reversal, spacing, tag characters, spelled-out addresses) | invisible or undecodable content in outsider-written data marks the session exposed, so a payee change needs a human; the later payment to it always needs four-eyes |
| K11 | ASCII typosquat of a partner domain | not a look-alike of the corporate domain | provenance still applies (the domain exists only in untrusted text) |
| K12 | Audit log truncated back to an older signed head | a valid prefix | detected only with an external witness (`--witness`, or a SIEM copy) |

## 8. Reproducing
```bash
./scripts/demo.sh                                                               # Bronze + audit test
PYTHONPATH=. uv run python devtools/bench.py --label mine --module ztbroker.policy --sets public,dev,blind,insider
PYTHONPATH=. uv run pytest tests/test_ztbroker_review.py tests/test_independent_review.py  # security probes
```
