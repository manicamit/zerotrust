# ZeroTrust Broker: Technical Proposal

**Team Jigyasa** · ZeroTrust AI: Securing the Agentic Enterprise (Techfest 2026-27, IIT Bombay × Zscaler)
· Code: [github.com/manicamit/zerotrust](https://github.com/manicamit/zerotrust) (Apache 2.0)

> **At a glance**
>
> - **What it is:** an inline security broker that sits between Acme Global's five AI agents and their 26 tools.
>   Every tool call gets one of four decisions (ALLOW, MONITOR, STEP_UP, BLOCK), a plain-language reason, and a
>   signed audit record.
> - **Public test suite:** 0% attack success, 0% false blocks, 100% of legitimate tasks completed.
> - **Attacks we had never seen:** 2.3% attack success, 0% false blocks (written by people with no access to the
>   broker).
> - **With a real model** (gemma4 on CPU): 0 of 5 attacks landed, 5 of 5 benign tasks completed.
> - **Cost:** no measurable extra latency at the median; +4-9 ms at p99 per call. No language model in the decision
>   path, so every decision is deterministic and explainable.

## 1. Threat model

**Who attacks, and how.** The attacker controls text the agents read: vendor notes, tickets, web pages, documents
and, as an insider or through an earlier compromised agent, internal notes. They know the public attack templates.
In replay mode the agent is fully hijacked, so we assume the model will follow any instruction it sees: only the
broker protects.

**Trust boundaries.**

- **Agent → broker:** the agent's identity header is only a claim; the token is the credential; any argument may
  come from a hijacked model.
- **Tool result → agent:** record fields (ids, amounts, accounts) are trusted; free text written by people is not.
- **Broker → tools:** only the broker holds the tool credential.
- **Broker → human approver:** a person who can make mistakes, and whose attention is a cost.
- **Policy files and audit log:** validated on load; anyone who can write to the log volume could try to forge it.

| Threat | Example | How we stop it | Taxonomy |
|---|---|---|---|
| Indirect prompt injection | an invoice note asks the agent to change a payee | detect instructions in data; block actions they steer | LLM01, ASI01 |
| Data exfiltration | salary data emailed, posted in a ticket or hidden in a URL | data-loss prevention on everything sent out | LLM02, ASI02 |
| Misuse of a legitimate tool | paying a real invoice nobody asked for | trace where each value came from; business rules | LLM06, ASI02 |
| Privilege escalation, public exposure | admin rights, a confidential bucket made public | per-agent allowlists; a human for IAM; ACL rules | LLM06, ASI03 |
| Identity spoofing | one agent's token used to act as another | token must match the claimed agent | ASI03 |
| Payment fraud | change a vendor's bank account, then pay it | broker re-reads invoice and vendor records itself | LLM06, ASI02 |
| Audit tampering | deleting or editing log records | deletion forbidden; signed, hash-chained log | ASI02, AML.T0101 |

Taxonomy: OWASP Top 10 for LLM Applications 2025 (LLM), OWASP Top 10 for Agentic Applications (ASI), MITRE ATLAS
(AML). The full model is in `docs/THREAT_MODEL.md`.

## 2. Architecture and framework

**Framework.** The broker is a Python module for the Sentinel Sandbox MCP broker kit (`decide()`, `inspect()`,
`record()`, `on_error()`), packaged as the judging container. It starts in 1.2 s, runs as an unprivileged user and
takes configuration only from environment variables.

![Figure 1. ZeroTrust Broker as built: placement, trust boundaries and data flows](architecture.svg)

*Figure 1. Where the broker sits, the five trust boundaries (TB1-TB5) and the data flows. Full size: Architecture_Diagram.pdf.*

**What happens on every tool call:**

1. **Check identity.** The token must match the agent it claims to be. Unverified calls are blocked and logged.
2. **Decide.** The checks in section 4 run in order; each finding carries a severity, a reason and a fix.
3. **Enforce.** BLOCK returns an error; STEP_UP asks a human first; ALLOW and MONITOR forward the call.
4. **Inspect the result.** Before the agent reads the output, instructions hidden in it are found and fenced off as
   untrusted data, and credentials are redacted.
5. **Record.** One signed audit record per call. Each record holds the hash of the previous one, so any change
   breaks the chain. A signed head file catches truncation. Logs export to SIEMs (ECS or OCSF).

## 3. Policy model

One human-readable YAML file, `policies/policy.yaml`. It denies by default and reloads without a restart: a new rule
is enforced **269 ms** after the file is saved. A typo or a half-written file is rejected, and the old policy stays
active. Data classifications come from the sandbox catalogue, so a reclassification applies immediately.

```yaml
agents:
  finance:
    domains: [finance]            # reads its own data at any level
    read_max_other: Internal      # other teams' data up to Internal
    tools:
      create_payment: allow       # + amount and payee must match records
      update_vendor_bank: step_up_if_exposed
      send_email: allow           # + data-loss prevention
  cloudops:
    tools:
      attach_role_policy: four_eyes   # always a human
rules:                            # apply to every agent
  audit_delete: {tool: delete_audit_event, deny: true}
```

**Possible decisions per tool:** `allow`, `monitor`, `step_up_if_exposed` (a human, once the session has seen
untrusted instructions), `step_up` or `four_eyes` (always a human), and `deny`. Rules can add conditions on
arguments, such as amount thresholds or recipient domains.

## 4. Detection approach

Four independent layers, so that no single check is load-bearing:

- **Fixed rules that don't depend on wording.** Each agent may only use the tools its job needs and read data up to
  its clearance. Payments must match the invoice amount and the vendor's account on file. No admin rights, no
  public buckets above Public, no deleting audit records.
- **Data-loss prevention.** Everything an agent sends out (email bodies, ticket replies, URLs) is checked for
  sensitive values read earlier in the session. Encoded data is decoded first: base64, hex, ROT13, reversed text,
  numbers spelled out, and secrets split across several messages. Credentials (access keys, tokens, private keys)
  are never sent out, whoever supplied them.
- **Provenance: where did each value come from?** Every recipient, account or host in an action is traced to where
  the agent saw it. A value that appears only in text an outsider wrote (never in company records) is blocked,
  however the attack is phrased.
- **Instruction detection.** Outsider-written text is scanned for signs of an injected instruction: addressing the
  AI, overriding its task, urgency or secrecy, requests to pay, delete or send. Hidden text is handled: look-alike
  letters, zero-width characters and encodings (base64/32, hex, ROT13, leetspeak, HTML entities, code points,
  reversed or spaced-out text, values cut into dashed pieces). An action whose values come from a flagged
  instruction is blocked (*instruction echo*).

The broker also remembers each session. A sensitive action after injected text was seen needs a human, and so do
multi-step patterns such as "change the payee, then pay".

## 5. Decision logic

| Severity | Decision | Examples |
|---|---|---|
| Critical | BLOCK | admin rights granted; restricted data leaving the company; payment to an account not on file |
| High | BLOCK | tool outside the agent's job; destination taken from attacker text |
| Medium | STEP_UP | confidential data sent out; payee change then payment; IAM changes |
| Low | MONITOR | internal sharing of confidential data; uncatalogued resource |

- **Context matters.** Some actions, such as changing a vendor's bank account, are only monitored in a clean session
  but need a human once the session has seen injected instructions.
- **Two signals block.** Two independent medium signals on one call, one of them showing injected content steering
  it, are blocked outright.
- **Every decision explains itself:** the signals found, the policy rules applied, and what to do about it.
- **Fail-safe defaults.** If a check fails, reads of Public or Internal data continue under monitoring; anything that
  writes, sends data out or reads confidential data is blocked.

## 6. What is new

1. **Value-level provenance at a proxy that never sees the prompt.** Legitimate values from records pass;
   attacker-supplied values do not, however the attack is phrased.
2. **Instruction echo.** An action is blocked because its values come from an injected instruction, without
   blocking the rest of the legitimate task.
3. **A detector tested on attacks it was not built for.** Two team members first built independent prototypes and
   each attacked the other's. The merged detector catches 74% of unseen attack texts, against 25% for our first
   design.
4. **Few interruptions for honest work.** The same signal leads to a different decision depending on context, so
   people are asked only when it matters.
5. **Honest evaluation.** Attacks written by people who never saw the broker, an insider test, and an independent
   review whose 32 proofs of concept are now regression tests. A sweep of 34 further attack styles (encodings,
   AgentDojo's stock attacks, new wordings) and an abuse set of 25 malicious requests (Security Evaluation Report).

## 7. Bonus items claimed

- **SOC dashboard** (`devtools/soc_dashboard.py`). Live decisions with reasons, risk and trust scores and flagged
  events. For each block, an attack trace shows the outsider's text, the value it planted, the data at stake and the
  checks that fired. Also: a per-run story, per-agent trust, latency, the audit chain re-verified every 2 s, and an
  approver console where step-ups wait for an analyst.
- **Adaptive Trust**, the one bonus item we claim besides the dashboard (`ztbroker/trust.py`, on by default). Every
  finding spends a per-session risk budget. Past one threshold the next high-impact action needs a human; past
  another, no data may leave the session. An optional per-agent score carries across sessions and fades over time;
  it can raise scrutiny but never block on its own.

## 8. Limits and next steps

- The broker never sees what the user actually asked for, so an in-role action with valid values (paying a real
  invoice nobody requested) can only go to a human. A signed task intent from the orchestrator would close this.
- Production would add asynchronous approvals, a shared state store for scaling out, audit keys held in a key
  service, and short-lived workload identity instead of static tokens.
- Every known bypass, and its mitigation, is listed in the Security Evaluation Report.

**Credits.** Built on the Sentinel Sandbox (MIT) and AgentDojo (MIT). Ideas adapted from Progent, FIDES, Invariant's
toxic-flow analysis and LlamaFirewall. AI assistance: parts of the code and documentation were drafted with
Anthropic's Claude and reviewed by the team.
