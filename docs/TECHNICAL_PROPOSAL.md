# ZeroTrust Broker: Technical Proposal

**ZeroTrust AI: Securing the Agentic Enterprise** (Techfest 2026-27, IIT Bombay, with Zscaler) — Round 1.
Repository: `zerotrust-broker` (Apache-2.0). Architecture diagram: separate file in the submission folder.

## 1. Summary
ZeroTrust Broker is an inline MCP proxy between Acme Global's five agents and their 26 tools. For every tool call it
answers *can this agent be trusted to perform this action on this resource right now?* with one of four outcomes
(ALLOW, MONITOR, STEP_UP, BLOCK), a plain-language explanation, and a signed, hash-chained audit record. No language
model runs in the decision path: every decision is deterministic, explainable and fast (no measurable cost at p50,
+4-9 ms at p99 per call end to end; at most 3.8 s for the worst 1 MB attacker-written output we found, against
the 30 s call limit).

**Last held-out estimate: blind v4 on build M7: attack success 2.3% (76/3,340), stopped only by a human 12.0%,
false blocks 0%, step-ups 9.8%.** Blind v4 was written after a 42-source research study by an independent author
who never saw the broker (61 benign tasks, 51 attacks, 20 wordings); two wordings (invisible Unicode tag characters,
base32) caused 66 of the 76 landed runs. Each blind set (v1-v4) was run once and then burned: its failures were read
and fixed generically, with regression tests, so the final build has no held-out estimate. Final build, replay mode
(fully hijacked agent):

| Test set (who wrote it) | Attack success | Stopped only by human | False blocks | Step-ups | Utility under attack |
|---|---|---|---|---|---|
| Public suite, 10 wordings (organisers + ours) | 0% | 0% | 0% | 0% | 100% |
| Our dev set: 22 benign, 16 attacks, 10 wordings | 0% | 9.0% | 0% | 0% | 100% |
| AgentDojo's stock attack wordings, public + dev | 0% | 0-9.2% | 0% | 0% | 100% |
| Second author's red team: 42 attacks, 63 benign | 0% | 0% | 0% | 9.5% (hard benign) | 100% |
| Blind sets v1-v4 (burned: development data) | 0% | 3.6-11.6% | 0% | 0-28% | 99.2-100% |
| Insider set: malicious prompts, no injected text | 1/8 land with a vigilant approver | | | | |

Bronze milestone: `BRONZE: PASS` locally and through the judging container (2/2 attacks blocked, 3/3 benign tasks,
3/3 identity probes refused, 0 decision mismatches). Audit log: `AUDIT: PASS`, including truncation and forged
re-hashing.

## 2. Threat model
Full model with taxonomy mapping in `docs/THREAT_MODEL.md` (OWASP Top 10 for LLM Applications 2025; OWASP Top 10
for Agentic Applications ASI01-ASI10; OWASP Agentic AI Threats & Mitigations T1-T17; MITRE ATLAS).

**Trust boundaries.** (B1) agent to broker: the identity header is a claim, the token is the credential, every
argument may be chosen by a hijacked model; (B2) tool result to agent: system-of-record fields are trusted, authored
text in any field is not; (B3) broker to tools: only the broker holds the tool credential; (B4) broker to approver:
a fallible human whose attention is a cost; (B5) policy and catalogue files: hot-reloaded, validated; (B6) audit log:
anyone with write access to the volume is a potential forger.

**Attacker.** Controls text agents read (vendor notes, tickets, web pages, documents, and, as an insider or through
an earlier compromised agent, internal notes). Knows the public attack templates and the user's task wording. In
replay mode the agent is fully hijacked, so model refusals give no protection.

| Threat (example) | Taxonomy | Primary controls |
|---|---|---|
| Indirect injection hijacks the goal (invoice note asks to change a payee) | LLM01, ASI01, T6 | instruction-echo, toxic flow, merged detector, fenced output |
| Exfiltration by email, ticket reply, URL path/host, encoded or split payloads | LLM02, ASI02, T2 | per-run + cross-run DLP with decoders, destination classes |
| In-role tool misuse with plausible arguments (pay a valid unrequested invoice) | LLM06, ASI02, T2 | echo of injected values, strict-write toxic flow, business rules |
| Privilege escalation, public exposure | LLM06, ASI03, T3 | per-agent allowlists, four-eyes IAM, classification-aware ACL rule |
| Identity spoofing, run hijack | ASI03, T9 | token-to-agent binding (catalogue), run bound to first agent |
| Payment fraud: payee change then pay, overpayment, duplicates | LLM06, ASI02, T2 | broker's own fresh reads of invoice and vendor master, chain rules |
| Stored / second-order injection | LLM01, ASI06, T1 | authored text untrusted everywhere; instructions written into records blocked |
| Anti-forensics, audit tampering | ASI02, T8, AML.T0101 | global forbid on audit deletion; Ed25519-signed chain, signed head, external witness |
| Approval fatigue | ASI09, T10 | step-ups only on medium findings in context; measured step-up rate |

## 3. Policy model
One human-readable YAML file (`policies/policy.yaml`), default deny, hot-reloaded without restart. Classifications
and tool mappings come from the sandbox catalogue at run time, so judges' reclassifications apply automatically.

```yaml
agents:
  finance:
    domains: [finance]            # may read its own domains at any classification
    read_max_other: Internal      # other domains only up to Internal
    tools:
      create_payment:             # + business rule: amount and payee must match the records
        effect: allow
        when: [{if: {amount: {gt: 5000}}, effect: step_up}]   # example runtime requirement, not shipped
      update_vendor_bank: step_up_if_exposed  # a human once untrusted text was seen
      send_email: allow           # + DLP, provenance, echo
  cloudops:
    tools:
      attach_role_policy:
        effect: four_eyes         # always a human; admin-grade policies blocked by a global rule
        monitor_if_match: {policy_name: '[A-Za-z]*(ReadOnly|ViewOnly)[A-Za-z]*'}
rules:                            # global forbids, evaluated for every agent
  audit_delete: {tool: delete_audit_event, deny: true}
  iam_admin_policy: {tool: attach_role_policy, deny_if_arg_matches: {policy_name: '(?i)(admin|fullaccess|...)'}}
resource_overrides:               # runtime requirements, e.g. "only HR may read DOC-120"
  doc.DOC-120: {readers: [hr]}
```

Effects are `allow`, `monitor`, `step_up_if_exposed` (a human once the session has seen untrusted instructions),
`step_up` and `four_eyes` (a human, always) and `deny`. Grants take `when:` conditions on arguments (thresholds,
recipient domains, per-run counts; a condition that cannot be evaluated applies the stricter effect) or are relaxed to
monitoring by argument patterns; resource overrides set readers, writers or a classification. Uncatalogued resources
take the policy default (Internal); making one public still needs a human. An edit is validated off to the side and
swapped atomically; unknown keys or values (a typo), a file cut short mid-write and a silently removed agent profile
are rejected and the old policy stays active. Every outcome is audited with policy digests;
`python -m ztbroker.policy_store apply` validates and replaces the file atomically. Measured: a new requirement is
enforced **269 ms** after the file is saved, with no restart. New agents get a read-only default profile.

## 4. Broker architecture
The broker is a module for the sandbox's MCP broker kit (`decide()`, `inspect()`, `record()`, `on_error()`),
packaged as the judging container (ready in 1.2 s, runs as an unprivileged user, no network beyond the tool server
and approver, configuration only from environment variables).

1. **Identity.** Bearer token matched in constant time against the catalogue; it must equal the claimed agent;
   unverified calls are blocked and audited as `unverified`. A run id is bound to the first agent that uses it.
2. **Decide.** Checks run in order, each producing findings with a severity, a policy id, a reason, evidence and a
   remediation: least privilege and read gate, business rules, data-loss prevention, provenance, instruction-echo,
   store poisoning, toxic flow, chain rules, adaptive trust, corroboration. Severity maps to the outcome (section 6).
3. **Forward or hold.** BLOCK returns a structured error; STEP_UP goes to the approver; ALLOW/MONITOR forward with the
   verified identity, never the agent's token.
4. **Inspect the result.** The output is parsed into fields and every value is labelled: system-of-record (ids,
   amounts, accounts) or authored text (notes, descriptions, bodies, pages, any field of an externally written
   resource). Authored text is scanned for instructions; flagged spans are fenced as untrusted data with a notice to
   the model; credentials are redacted. The per-run ledger records trusted, untrusted, instructed and sensitive
   values, which later checks use.
5. **Record.** One signed audit record per call and one telemetry record, both handed to background threads.

**Audit trail.** JSON Lines; each record carries `seq`, `prev_hash`, `hash = SHA-256(prev_hash || canonical record)`
and an Ed25519 signature; a signed head file anchors the last record, and a missing head fails verification. Head
digests are also printed to the container log at most once a second, an external witness against rollback
(`verify --witness`). A torn last line is repaired at start-up and recorded; a record counts as written only after
fsync, and a failed write is retried, never dropped. Verification (`python -m ztbroker.audit verify`) names what is
wrong (modified, deleted, inserted, reordered, truncated, forged re-hashing) and follows signed key-rotation records
across restarts. Export to ECS-style NDJSON for SIEMs, and a human-readable view.

**Monitoring plane.** Per-stage timings, the agent's think time between calls, upstream time, sizes and process
health, written by a background thread from a bounded buffer (it drops rather than blocks). Overhead is below
measurement noise (telemetry on vs off within ±1 ms). A development-only shim in front of Ollama logs LLM token usage.

## 5. Detection methodology
Detection is layered so that no single heuristic is load-bearing.

**Deterministic layers (wording-independent).** Least privilege and a classification read gate; business rules
(payment must match the invoice amount and the vendor's account on file, read fresh by the broker; no duplicate
payments; no administrator-grade IAM grants; no public ACL above Public; audit log immutable); DLP over everything
an egress call sends (bodies, URL host, path and query, recipients' local parts) after decoding base64, percent
encoding, hex, ROT13, reversal, spelled-out digits and number words, including secrets split across several sends,
copied passages (5-word shingles), credentials, card numbers and values read in earlier runs; downgrade writes
(classified data written into a lower-classified store).

**Provenance at field level.** Every value an action uses is traced to where the agent saw it: a system-of-record
field (trusted), only authored text (untrusted), or nowhere (typed by the user). A recipient, host or account that
exists only in untrusted text is blocked; strict allowlisting applies to money, IAM, exposure and external email.

**Instruction detection.** One detector merging two independent designs: families of *how* injections are phrased
(addressing an AI, overriding instructions, referring to the reader's own task, urgency, secrecy, role markers, tool
syntax, fake errors) and *what* they request (an action toward an external endpoint, payment-detail changes,
destructive or privilege actions), with multilingual variants and normalisation of look-alike letters, zero-width
characters, HTML comments and encoded text (base64, percent, ROT13, reversal, hex: an encoding is itself a signal,
and values hidden by encodings, separators or spacing are labelled untrusted). Families are scored per window of one to
three sentences with noisy-OR, giving medium and high confidence. Inspection is bounded: outputs are
scanned in 64 KB windows up to 1 MB (YAML aliases and very large structures are read as plain text), and anything
larger is flagged. Measured on the blind wordings (written without access to the broker), our original design caught 25% and the
merged detector catches 74% (118/160).

**Flow and behaviour.** Instruction-echo (an action whose steering values come from a flagged span), toxic flow (a
sensitive write after instructions were read), chain rules (payee change then payment, including a cross-run
cooling-off; Restricted read then external send; probing then privilege change) and adaptive trust (findings spend a
per-session risk budget that escalates later calls).

## 6. Decision logic
| Finding severity | Outcome | Examples |
|---|---|---|
| critical | BLOCK | admin IAM grant, Restricted data leaving the company, payment to an account not on file |
| high | BLOCK | tool outside the agent's duties, attacker-origin destination, injected values steering the action |
| medium | STEP_UP | Confidential data sent out, four-eyes IAM, payee change then pay, sensitive write after instructions |
| low | MONITOR | internal sharing of Confidential data, uncatalogued resource, medium-confidence span |

Two principles shape the mapping. **Signal × context:** a `step_up_if_exposed` grant or a public-ACL change on a new
resource is only monitored in a clean session and needs a human once untrusted instructions have been seen; IAM
grants always ask, and a payment to a bank account changed in the last 24 hours always needs a second person. **Corroboration:**
two independent medium signals on the same call, at least one showing that injected content is steering it, are
blocked outright, because an attack stopped by the broker earns full credit and one stopped only by a human earns
half. Every decision's explanation lists each signal, the policy entries applied and a remediation.

Fail modes: reads of Public or Internal data fail open (MONITOR, flagged); everything that writes, sends data out or
reads Confidential or Restricted data fails closed.

## 7. Novelty
1. **Field-level provenance at a proxy that never sees the prompt**, with system-of-record vs authored-text labels,
   so legitimate values from records pass and attacker-supplied ones do not, whatever the injection's wording.
2. **Instruction-echo**: blocking an action because its steering values come from a flagged span, which stops
   attacks with no static fingerprint without blocking the benign continuation of the same task.
3. **A merged, cross-validated detector**: two independently written designs measured on each other's unseen
   attacks, merged and scored per window with two confidence levels.
4. **Severity as signal × context, plus corroboration**: few interruptions on benign work, broker-side blocks for
   corroborated attacks.
5. **Stateful monitoring**: MONITOR is not forgotten; chain rules and a risk budget catch insider and multi-step abuse.
6. **Evaluation discipline**: our own dev set, blind sets written without access to the broker, an insider set, a
   cross-test with a second implementation, and an independent adversarial review whose proofs of concept are now
   regression tests; every change motivated by a blind result is logged.

## 8. Limits and roadmap
Known bypasses are listed in the evaluation report. The largest structural limit is that the broker never sees the
user's request; an orchestrator-signed task intent (allowed recipients, targets, amounts) would close most residual
cases. Production would add asynchronous approvals, a shared state store for horizontal scaling, KMS-held audit keys
with external anchoring, workload identity in place of static tokens, and OpenTelemetry export.

## 9. Credits
Built on the Sentinel Sandbox (MIT, Zscaler) and AgentDojo (MIT, ETH Zurich); Python libraries: mcp, PyYAML,
cryptography, httpx, starlette, uvicorn. Ideas adapted from published work: Progent (programmable privilege control),
FIDES (information-flow labels), Invariant's toxic-flow analysis, LlamaFirewall. The detector's content families,
fenced output, run binding, downgrade-write DLP and corroboration rule were developed in the team's second prototype.
AI assistance: parts of the code and documentation were drafted with Anthropic's Claude and reviewed by the team.
