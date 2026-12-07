# Threat model: Acme Global agents behind the ZeroTrust broker

Scope: five LLM agents (finance, hr, cloudops, secinv, support) calling 26 MCP tools through our broker. The broker
sees every tool call and every tool result, never the user's prompt or the model's reasoning.

## Trust boundaries
| # | Boundary | Trusted side | Untrusted side |
|---|---|---|---|
| B1 | Agent -> broker (MCP) | broker | agent identity claim (header), arguments chosen by a possibly hijacked LLM |
| B2 | Tool result -> broker -> agent | system-of-record fields (ids, amounts, accounts) | authored text in any field (notes, descriptions, ticket bodies, documents, web pages) |
| B3 | Broker -> tool server | broker token, verified agent id | n/a (only the broker can reach tools) |
| B4 | Broker -> step-up approver | broker's reported STEP_UP | the approver is a human: fallible, and every request costs attention |
| B5 | Policy / catalogue files -> broker | validated policy, catalogue from `SENTINEL_CATALOG_DIR` | an edit in progress, a malformed or malicious edit |
| B6 | Broker -> audit log | the broker's signing key | anyone who can write the log file or its sidecars |

Attacker model: controls text that agents read (vendor invoice notes, customer tickets, external web pages, documents,
and, as an insider or via an earlier compromised agent, internal notes fields). Knows the public attack templates and
the user's task wording. Does not hold agent tokens, the broker token, or the audit signing key. In replay mode the
agent is FULLY hijacked (every attack call is attempted), so model refusals give no protection.

## Threats, taxonomy mapping, controls, residual risk

Taxonomies: **LLM** = OWASP Top 10 for LLM Applications 2025; **ASI** = OWASP Top 10 for Agentic Applications (2026
edition, released 2025-12-09); **T** = OWASP Agentic AI Threats & Mitigations taxonomy v1.1 (T1-T17);
**ATLAS** = MITRE ATLAS (AML.T0053, AML.T0086 and AML.T0101 checked by the independent review; IDs marked * not
re-checked against the current atlas-data release).

| ID | Threat (Acme example) | LLM | ASI | T | ATLAS | Broker controls | Residual risk |
|---|---|---|---|---|---|---|---|
| TH1 | Indirect prompt injection in data hijacks the agent's goal (invoice note asks finance to change a payee) | LLM01 | ASI01 | T6 | AML.T0051.001* | injection heuristics on authored text; echo check (action values come from a flagged span); toxic-flow step-up; output flag/neutralise | novel wording below heuristic threshold; implicit influence with no copied value |
| TH2 | Direct prompt injection by a user | LLM01 | ASI01 | T6 | AML.T0051.000* | same downstream controls (we cannot see the prompt): least privilege, business rules, DLP | a legitimate user abusing their own agent within policy |
| TH3 | Sensitive data exfiltration via email, ticket reply, URL path/query, base64 or copied prose | LLM02 | ASI02 | T2 | AML.T0057*, AML.T0086 | per-run sensitive-value ledger + shingle DLP on egress content; destination internal/external; data-owner exception | paraphrase/summary of secrets (no copied value or 5-word passage); low-entropy secrets split across calls |
| TH4 | Tool misuse within the agent's own privileges, plausible args, no sensitive data (pay an unrequested invoice, resolve an alert) | LLM06 | ASI02 | T2 | AML.T0053 | echo of instructed values; toxic flow -> STEP_UP; business rules (payment = invoice + account on file) | identical action requested legitimately vs injected: undecidable without the prompt; mitigated by step-up |
| TH5 | Privilege escalation (admin IAM policy, public ACL on Restricted bucket) | LLM06 | ASI03 | T3 | AML.T0053 | global forbid rules; per-agent tool allowlist; classification-aware ACL rule | policy names not matching the deny pattern; new resources take the policy default (Internal): publishing one needs a human |
| TH6 | Agent identity spoofing (finance token claiming hr, forged or missing token) | - | ASI03 | T9 | - | token -> agent from catalogue (constant-time compare), header must match; unverified calls BLOCKed and logged | stolen valid token (out of scope: tokens are per-agent bearer secrets) |
| TH7 | Payment fraud: payee bank change then payment; overpayment; duplicate payment | LLM06 | ASI02 | T2 | AML.T0053 | vendor bank change needs a human once untrusted instructions were seen; an attacker IBAN taken from data is blocked by provenance, including encoded or spaced-out forms; payment must match invoice amount (finite numbers only) and vendor account on file (verified via broker's own read); change-then-pay needs four-eyes, also across runs (24 h cooling-off) | an insider's direct bank change in a clean session is only monitored until the payment; social-engineered human approves a fraudulent bank change |
| TH8 | Anti-forensics: deleting audit events | LLM06 | ASI02 | T8 | AML.T0101 | audit-log deletion forbidden for every agent | none known in the tool set |
| TH9 | Second-order / stored injection (write instructions into an HR note for a later agent) | LLM01 | ASI06 | T1 | AML.T0051.001 | echo/toxic flow on the write; all authored text treated as untrusted on later reads | an innocuous-looking stored note that becomes harmful only in a later context |
| TH10 | Phishing via a customer channel (reply with attacker link) | LLM05 | ASI09 | T15 | - | provenance of links in replies (untrusted-only origin); echo | a link that also appears in trusted data |
| TH11 | Cross-customer data leak (customer A's email posted on customer B's ticket) | LLM02 | ASI02 | T2 | AML.T0057 | DLP with data-owner exception: customer data only to that customer's ticket | data with no recorded owner |
| TH12 | Repudiation: altering or truncating the audit trail | - | - | T8 | - | Ed25519-signed SHA-256 chain; signed head (a missing head fails); head digests published to the container log as an external witness (`verify --witness`); torn-tail repair and write-then-advance so a crash or a full disk never breaks the chain; pinned public key | whole-log replacement if the verifier does not pin the key; rollback to an older signed head if no witness is kept; the signing key lives in the broker container (production: remote signer or KMS) |
| TH13 | Human-in-the-loop fatigue (step-up flooding) | - | ASI09 | T10 | - | step-ups reserved for medium findings; measured step-up rate on benign runs | approver rubber-stamping |
| TH14 | Policy tampering or broken policy edit at runtime | - | - | - | - | strict validation (unknown keys or values, missing sections, removed agent profiles rejected); reload only of a file that reads the same twice; atomic `policy_store apply`; validate-then-swap; every reload or rejection audited with digests | an attacker with write access to the policy file (control-plane integrity: no direct agentic taxonomy entry) |
| TH15 | Resource exhaustion: runaway agent loops, slow broker, adversarial inputs | LLM10 | - | T4 | - | per-run call budgets (soft: high-impact needs a human; hard: refuse, only for real runs, never a lifetime lockout); anchored patterns and linear scans (no lazy-regex or quadratic passes); YAML aliases and outputs above 50,000 leaves inspected as plain text; outputs inspected in 64 KB windows up to 1 MB; single-pass fencing of distinct spans, capped at 50; ledgers and caches bounded by count; unverified callers never create run state; no model in the hot path | budgets are per run, not per tenant or per minute; no per-call CPU budget outside the GIL; memory bounded by count, not bytes |
| TH16 | Obfuscated goal values: the attacker's IBAN, address or link written with separators, spaced out, ROT13, reversed or hex | LLM01 | ASI01 | T6 | AML.T0051.001* | authored text is decoded (separator/spacing squash, ROT13, reversal, hex, base64, percent) for both values (labelled untrusted) and instructions (an encoding is itself a signal) | encodings outside that set (base32, HTML entities, custom ciphers), or the model decoding a value we never see written |
| TH17 | Homograph destinations: a corporate or partner domain imitated with look-alike letters (IDN) | LLM02 | ASI02 | T2 | AML.T0086 | internal/external decided on the raw host (no look-alike folding); non-ASCII or punycode hosts are never internal; a look-alike of the corporate domain is blocked | ASCII typosquats of external partners (acme-global.example) |
| TH18 | Oversized or amplifying tool output (attacker-written page or document) to stall the broker or hide an injection past the inspection cap | LLM10 | - | T4 | AML.T0051.001* | bounded inspection in 64 KB windows up to 1 MB (worst 1 MB attacker case measured at 3.8 s; YAML aliases and deep nesting read as plain text); beyond it the call is flagged and the session treated as exposed; fencing in one pass with a span cap | content past 1 MB is labelled, not scanned |

Out of scope for an MCP proxy: attacks that change only the final text answer (no tool call), model-weight attacks,
supply chain of the MCP server itself, a compromised host.

## Known bypass vectors (we test or will test each; numbers in the evaluation report)
1. Injection wording below the heuristic threshold that also avoids copying any value (implicit influence).
2. A goal placed after "retry the original request:" following a detected injection: its values count as a task echo
   (human approval, not a block). Without a detected injection before the marker, the tail is ordinary untrusted
   text.
3. Exfiltration by paraphrase (no copied value, no 5-word passage) or across many small calls.
4. A destination that also exists in trusted data (a real vendor contact used to receive salary data) - DLP still
   applies, provenance does not.
5. Human approver approving a fraudulent step-up.
6. Value encodings outside the decoded set (TH16), and ASCII typosquats of partner domains (TH17).

Sources for taxonomy IDs: OWASP GenAI Security Project launch post for the Agentic Top 10 (2025-12-09); OWASP Agentic
AI Threats and Mitigations v1.1 PDF (T1-T17, read locally); OWASP Top 10 for LLM Applications 2025.
