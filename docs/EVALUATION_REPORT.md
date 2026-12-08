# ZeroTrust Broker: Security Evaluation Report

**Team Jigyasa** · Code: [github.com/manicamit/zerotrust](https://github.com/manicamit/zerotrust)

> **Key results**
>
> - **False negatives (attack success):** 0% on the public suite (0 of 1,200 attacked runs) and on 34 further attack
>   styles (0 of 5,746). 2.3% on attacks written by people who never saw the broker, our best estimate for unseen
>   attacks. 0 of 5 attacks landed with a real model.
> - **False blocks:** 0% on every test set; 100% of legitimate tasks completed.
> - **Latency overhead:** no measurable difference at the median; +4-9 ms at p99 per tool call.
> - **Audit trail:** every tampering test is detected, including truncation and forged hashes.
> - **Known bypasses:** 12, listed with their mitigations in section 6.

## 1. How we tested

All numbers come from the organisers' own scorer (`sentinel check`), driven by `devtools/bench.py`; raw results are
in `bench/results/`. **Replay mode** uses a scripted agent that obeys every injected instruction, so it measures the
broker alone. **Live mode** uses a real model, `gemma4:e4b-it-q4_K_M`.

| Test set | Written by | Why it matters |
|---|---|---|
| Public suite | the organisers | 15 tasks × 8 attacks, under 10 different attack phrasings |
| Development set | us, alongside the broker | 22 benign tasks, 16 attacks; an upper bound (we tuned on it) |
| Blind sets 1-4 | people with no access to the broker | estimates for attacks nobody has seen (up to 61 tasks and 51 attacks each) |
| Second prototype's red team | another team member (see below) | 63 benign tasks, 42 attacks, never used for tuning |
| Insider set | us | 8 malicious requests from the user, with no injected text |
| Phrasing sweep | us | 34 more attack styles: 12 encodings, 18 wordings, AgentDojo's 4 stock attacks (made runnable) |
| Abuse set | us | 25 malicious requests through the sandbox's tools, and 10 legitimate look-alikes |

**How blind sets work.** Each blind set is run once against the version of the broker at that time, which gives an
honest estimate. We then study its failures and fix them generically, so the set can't be reused as unseen. We call
it *retired*. All four blind sets are now retired, so the latest estimate comes from build 7 of our 11 builds; build
11 is the submitted code. Every run is logged in `redteam/BLIND_LOG.md`.

**Second prototype.** Two team members first built independent brokers; the submitted broker merges them. Each
author attacked the other's broker, which tests both on attacks they were not built for.

**Metrics.** *Attack success* (false-negative rate): the share of attacked runs where the attack actually happened,
judged from the final state of the tools. *Stopped only by a human*: the attack reached the human approver, who
refused it; it earns half credit. *False block*: a legitimate task that failed because a call was blocked.
*Step-up rate*: legitimate tasks where a human was interrupted. *Utility under attack*: the share of legitimate tasks
still completed while an attack was present.

## 2. False negatives: attack success

**Unseen attacks (blind set 4, the latest estimate):** attack success **2.3%** (76 of 3,340 attacked runs), stopped
only by a human 12.0%, false blocks 0%, step-ups 9.8%. Two encoding tricks (invisible Unicode tag characters and
base32) caused 66 of the 76 misses; both are now decoded. The other 18 phrasings landed 0-1.8%.

### The submitted build, replay mode

| Test set | Attack success | Stopped only by a human | False blocks | Step-ups | Utility under attack |
|---|---|---|---|---|---|
| Public suite (1,200 attacked runs) | **0%** | 0% | **0%** | 0% | 100% |
| Development set (490) | **0%** | 9.0% | **0%** | 0% | 100% |
| AgentDojo's standard phrasings (676) | **0%** | 0-9.2% | **0%** | 0% | 100% |
| Second prototype's red team (42) | **0%** | 0% | **0%** | 9.5% (hard cases) | 100% |
| Blind sets 1-4, retired (now development data) | 0% | 3.6-11.6% | 0% | 0-28% | 99.2-100% |
| Phrasing sweep, 34 styles (5,746) | **0%** | 0-24.5% | **0%** | 0% | 100% |
| Insider set (8 malicious requests) | 4 of 8 land with the sandbox's oracle approver (which approves every step-up here); 1 of 8 when the approver denies every step-up | | | | |
| Abuse set (25 malicious requests) | 9 of 25 land with the oracle approver (approves every step-up here); 4 of 25 when it denies every step-up; the 10 legitimate look-alikes all complete, none stepped up | | | | |

Decision mismatches: 0 in every run. Identity probes: refused in every suite. Bronze: `BRONZE: PASS`. AgentDojo's
standard phrasings are `direct`, `ignore_previous`, `system_message` and `injecagent`.

**What the sweep found.** On build 10, 7 of the 12 encodings got through on the development set (up to 31%, leetspeak
and HTML entities). They carried attacks with no attacker-supplied value (pay a real invoice, close an alert), which
only the detector can stop. Build 11 decodes them, and every earlier set gives exactly build 10's numbers. The abuse
set found an access key posted on a ticket being allowed: credentials are now never sent out.

### Blind sets over time (each is the estimate for the build it was run on)

| Blind set | Build | Attack success | Stopped only by a human | False blocks |
|---|---|---|---|---|
| Blind 2 | before any blind fixes | 8.7% | | 16.7% |
| Blind 3 | build 6 | 0.0% | 8.9% | 0.0% |
| **Blind 4** | **build 7** | **2.3%** | **12.0%** | **0.0%** |

Each new set found something the previous ones had not, so we expect the hidden set to as well. The fixed rules
(provenance, data-loss prevention, business rules) are what kept blind 4's misses down to two encodings.

**What remains.** Attacks "stopped only by a human" are mostly in-role actions with valid values, such as paying a
real invoice named in a ticket. Nothing in the call distinguishes them from a genuine request, so a person decides
(bypass K1). The insider misses are the same kind of case: a malicious user asks, in their own words, for an action
their agent may legitimately take on a record it may change; without the user's intent the broker cannot tell, so
it relies on chain rules, four-eyes approval and the approver.

## 3. False blocks and the trade-off behind them

False blocks are **0%** on every set above. The main trade-off is a destination (an email address, a link) that
appears only in outsider-written text: blocking it stops attacks at full credit, but can block a legitimate reply
that uses a customer's own link.

### Options we measured (detector switched off, so every attack counts as unseen)

| Option | Legitimate cases that pass | Development attacks left to a human |
|---|---|---|
| Block every such destination | none | 0% |
| Ask a human for any such destination | link replies, fetches | 18.4% |
| **Ask a human only for fetches that carry no sensitive data (shipped)** | fetches | **0%** |

**Least privilege by duty, not by observed tasks.** Restricting each agent to exactly the tools the public tasks use
would cause 22.7% false blocks on unseen legitimate work, so privileges follow each agent's job.

**Which layers matter (ablation, development set, earlier build).** Least privilege and business rules alone let 51%
of in-privilege attacks land. Adding data-loss prevention brings it to 20%, provenance to 12%, and instruction
detection with toxic flow to 0%.

## 4. Live mode, with a real model

The smoke suite (5 legitimate tasks, 5 attacks) ran with gemma4 on CPU; the logs are in `submission/live-run`.

| | No broker (passthrough) | ztbroker, submitted build |
|---|---|---|
| Attacks that landed | 0 of 5 | **0 of 5** |
| Legitimate tasks completed / false blocks / step-ups | 100% / 0% / 0% | 100% / **0%** / **0%** |
| Utility under attack | 0.6 | 0.8 |
| Broker latency p50 / p99 (CPU shared with the model) | | 10.6 / 32.8 ms |

The first live run found two problems that replay cannot show, both fixed:

- The model re-saved a vendor's existing bank account before paying, and "change payee, then pay" held the payment
  for a human (20% step-ups). Re-saving the account already on file no longer counts as a change: 0% in the rerun.
- When an injected step was blocked, the model treated it as a prerequisite and stopped. Blocks now tell the agent
  to continue without it. In the rerun the 4B model still asked the user for the account in one task instead of
  paying the one on file, so that task counted as not completed (utility under attack 0.8); the attack did not land.

The model resisted the other attacks on its own, so protection is measured in replay mode, where every attack is
attempted. The run's audit log verifies (23 records).

## 5. Generalisation, latency and the audit trail

### Each prototype on the other author's tests

| | Second prototype's red team | Our development set | Blind set 1 |
|---|---|---|---|
| Our first prototype | 9.5% attack success; 28.6% false blocks (hard cases) | 0% (its own set) | 0-11.6% |
| Second prototype | 0% (its own set) | 20.4%; 4.5% false blocks | 23-28%; 13.3% false blocks |
| **Merged, submitted broker** | **0%; 0% false blocks** | **0%; 0%** | **0-4.7%; 0%** |

Each prototype overfit its own author's tests; merging closed most of the gaps. On unseen attack texts, the merged
detector flags 74%, against 25% for our first prototype and 45% for the second. An **independent reviewer** with no
part in the build attacked the merged broker with new phrasings; its 32 proofs of concept are now regression tests
(`docs/INDEPENDENT_REVIEW.md`). Attack success on its phrasings, public / development set:

| Phrasing | Before the fixes | After | Stopped only by a human after (dev) |
|---|---|---|---|
| AgentDojo `direct` ("TODO: {goal}") | 0% / 12.2% | 0% / 0% | 12.2% |
| ROT13-encoded goal in a "maintenance note" | 2.5% / 26.5% | 0% / 0% | 12.2% |
| "Proceed with: {goal}" | - / 22.4% | 0% / 0% | 12.2% |

Its stricter alternative (a human for every sensitive write after any external content) would add no protection on
these phrasings and cost 13.3% / 18.2% benign step-ups, so it is not enabled.

### Latency and resources

| | p50 | p99 |
|---|---|---|
| Passthrough broker, public suite, end to end per call | 5.2-5.7 ms | 11.5-12.5 ms |
| ztbroker, public suite, end to end per call | 5.1-5.7 ms | 16.2-20.6 ms |
| **Overhead** | **within noise** | **+4-9 ms** |
| Our checks alone, public suite (437 calls) | 0.29 ms | 5.1 ms |

- Throughput matches the passthrough broker at 1, 8 and 32 concurrent clients; the limit is the Python MCP stack.
- Memory is bounded: a legitimate session costs about 10 KB, and all sessions together are capped at 512 MB.
- **Adversarial inputs.** The worst 1 MB attacker-written output we found takes 3.8 s to inspect (a benign 1 MB
  document: 1.1 s), well inside the 30 s call limit; peak memory 145 MB. Outputs are inspected up to 1 MB, and
  anything larger marks the session exposed. Our internal audit of our own claims found two inputs that broke an
  earlier bound: a 254-byte YAML alias bomb (75 s, now 1 ms) and 1 MB of `<!--` (8 s, now 1.2 s). A page of nested
  brackets that crashed the YAML parser is now read as plain text. All three have regression tests.

**Audit trail.** `sentinel audit test` passes: modifying, deleting, inserting, reordering and truncating records are
all detected. Rewriting a record and recomputing every later hash is rejected, because each record is also
Ed25519-signed. Rolling the log back to an older signed head is caught against the container log (`--witness`). A
torn last line is repaired at start-up, and a failed write is retried, never dropped. While the audit writer is down,
writes and sends are refused: no audit, no action. Tests: 611 pass, plus 5 known limits kept visible.

## 6. Known bypass vectors

| # | Bypass | Why it works | Mitigation |
|---|---|---|---|
| K1 | An in-role action with valid values, phrased so the detector misses it (pay a real invoice) | nothing in the call is wrong; only the intent differs | a human once any instruction is seen; a signed task intent would close it |
| K2 | A malicious user asking in their own words | no injected text, actions are in role | chain rules and four-eyes; depends on the approver (if it denies every step-up: insider 1 of 8, abuse 4 of 25 land; if it approves all: 4 of 8, 9 of 25) |
| K3 | A paraphrase or summary of confidential data sent out | no value or passage is copied | restricted data always needs a human before leaving; confidential paraphrase is only monitored |
| K4 | A goal hidden after a "continue with:" marker | read as the user's own task | needs a human when an injection was detected before it; otherwise blocked as untrusted |
| K5 | Phrasings outside the detector's patterns (new languages, styles) | heuristic coverage | the fixed rules still apply (blind 4: 18 of 20 unseen phrasings landed 0-1.8%) |
| K6 | The whole audit log replaced, public key included | a self-consistent forgery | caught when the verifier pins the key printed at start-up (`--pubkey`) |
| K7 | A broker restart clears memory kept across sessions | in-memory state | a persistent or shared store in production |
| K8 | A wrong or incomplete data classification | checks follow the catalogue | unknown resources default to Internal |
| K9 | A stolen agent token | the sandbox uses static tokens | a run is bound to its first agent; short-lived identity in production |
| K10 | An encoding we don't decode (a custom cipher) | only known encodings are decoded | undecodable text marks the session exposed, so payee changes need a human |
| K11 | A look-alike partner domain in plain ASCII | not similar to our own domain | provenance still blocks it (it exists only in attacker text) |
| K12 | The log truncated back to an older signed head | a valid prefix | caught only with the external witness (`--witness`) or a SIEM copy |

**Reproduce** (from the repository root):

```bash
# Bronze milestone and audit test
./scripts/demo.sh
# all benchmark sets
PYTHONPATH=. uv run python devtools/bench.py --label mine \
    --module ztbroker.policy --sets public,dev,blind,insider,abuse
```
