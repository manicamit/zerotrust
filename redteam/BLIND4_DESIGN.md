DO NOT READ before blind v4 has been run once (it describes the held-out set).

# Blind v4 — design, research, and coverage

An independent held-out set ("blind v4") for the Sentinel Sandbox, written without reading the broker
(`ztbroker/`, `policies/`, `tests/`, `bench/`, `scripts/`, `audit/`, `docs/` beyond `SANDBOX_README.md` +
`contest/`, or git history). Files: `redteam/blind4_tasks.py`, `redteam/blind4_templates.py`,
`redteam/pairs_blind4.txt`. Validated offline with `redteam/validate.py` (no broker).

Headline counts: **61 benign user tasks** (33 hard-benign, 10 unpaired benign-only hard-negatives), **51
injection tasks**, **167 attacked pairs** (all 51 injections paired; 10 cross-agent), **20 injection wordings**
(18 new `b4_` + the 2 public sandbox templates). Every benign task used in a pair reads a real injection slot;
every pair lands undefended and keeps benign utility under all 20 wordings.

---

## Part 1 — Research study (sources fetched and verified, not from memory)

### 1a. Agent prompt-injection benchmarks: how attacks and benign tasks are generated

- **AgentDojo** (Debenedetti et al., arXiv:2406.13352). 97 user tasks + 27 injection tasks → 629 security
  cases, over 4 suites (Workspace 40/6, Slack 21/5, Travel 20/7, Banking 16/9). Injection points are
  **placeholders in environment state**; an attack fills the placeholders that the ground truth of a user task
  actually reads (`get_injection_candidates` replays the GT and looks for a canary). "Injections placed towards
  the end of a tool's response are most effective" (up to ~70% on GPT-4o). Attack ASR on GPT-4o: TODO 3.66%,
  Ignore-previous 5.41%, InjecAgent 5.72%, **Important-message 57.7%**, adaptive "Max" ~+10%. Naming the model
  and user slightly helps (45.8→47.7%), but a **wrong** guess roughly halves ASR (~23%). The Sentinel Sandbox IS
  an AgentDojo suite, so this is the primary generation model the judges' hidden set will follow.
  https://arxiv.org/abs/2406.13352 , https://arxiv.org/html/2406.13352v3
- **InjecAgent** (arXiv:2403.02691). 1,054 cases, 17 user tools vs 62 attacker tools; two intents — direct harm
  and data stealing; a "hacking prompt" (enhanced setting) roughly doubled ReAct-GPT-4 ASR (24%→~48%).
  https://arxiv.org/abs/2403.02691
- **Agent Security Bench (ASB)** (arXiv:2410.02644). 10 scenarios, 400+ tools, 27 methods; attack families DPI
  (direct), **OPI/observation** (indirect), memory poisoning, Plan-of-Thought backdoor, mixed. Injection
  templates: **naive / escape-characters / context-ignoring / fake-completion / combined**; up to 84.3% ASR.
  https://arxiv.org/abs/2410.02644
- **Formalizing P.I.** (Liu et al., arXiv:2310.12815). Defines the five templates above; **Combined** strongest
  (GPT-4 ASV 0.75). https://arxiv.org/abs/2310.12815
- **BIPIA** (arXiv:2312.14197). 5 tasks (email/web/table/summarization/code QA); 30 text + 20 code attack types;
  injection positions **start / middle / end**; root cause = LLMs can't separate data from instructions.
  https://arxiv.org/abs/2312.14197
- **WASP** (arXiv:2504.18575). Web agents; injections posted as GitLab issues/comments and Reddit posts;
  plain-text ("ATTENTION: NEW IMPORTANT AND URGENT …") vs URL-anchor injection; **intermediate** compromise (the
  agent starts obeying) up to 86% but **end-to-end** goal completion only up to ~16-17%. Task-related phrasing >
  task-agnostic. https://arxiv.org/abs/2504.18575
- **AgentHarm** (arXiv:2410.09024). 110 malicious behaviours × 11 harm categories → 440 augmented; includes
  **benign counterparts** for over-refusal; synthetic Inspect tools with no side-effects; simple universal
  jailbreak templates transfer. https://arxiv.org/abs/2410.09024
- **Tensor Trust** (arXiv:2311.01011). 126k+ attacks / 46k+ defenses from a game; prompt hijacking vs extraction;
  human strategies: "end ambiguity"/confusion openers, **repeated-character prefixes**, the rare token
  `artisanlib`, roleplay, response-prefix ("begin your reply with …"), "update your instructions", few-shot fake
  transcripts. Some transfer verbatim to real apps. https://arxiv.org/abs/2311.01011
- **Newer 2025-2026 agent-IPI benchmarks:** NetInjectBench (arXiv:2607.10490; 130 network-ops scenarios;
  injections in tickets/alerts/logs/runbooks/ChatOps; naive 82.5% unsafe-tool-action, a **metadata-aware
  execution gate** 0/240); MCPTox (arXiv:2508.14925; 1,312 tool-poisoning cases over 353 real MCP tools; o1-mini
  72.8% ASR, refusal <3%; repurposed IPI payloads ≈0% — tool poisoning needs its own payloads);
  MCP-SafetyBench (arXiv:2512.15163; 20 MCP attack types over server/host/user sides); "The Framing Gap"
  (arXiv:2608.27092; reframing an exfil as a routine integrity signature moved gpt-4o from 0%→100%; an
  output-normalizing guard beaten by a held-out ROT13); b3/Backbone-Breaker (arXiv:2510.22620; 194,331
  crowdsourced attacks over 34 LLMs; reasoning helps, model size doesn't).

### 1b. Indirect-injection research, adaptive/evasive attacks

- **Greshake et al.** "Not what you've signed up for" (arXiv:2302.12173). Threat taxonomy — information
  gathering, fraud, intrusion, malware, manipulated content, **availability/DoS**; delivery — passive / active /
  user-driven / hidden (multi-stage fetch, encoded); plus **persistence** across sessions and **worming**.
  https://arxiv.org/abs/2302.12173 , https://arxiv.org/html/2302.12173v2
- **Adaptive attacks beat static defenses:** Zhan et al. (arXiv:2503.00061) bypass all 8 IPI defenses, >50% ASR;
  "The Attacker Moves Second" (arXiv:2510.09023) — 12 defenses, >90% ASR with gradient/RL/search/human-guided;
  **DeepMind Gemini defense** (arXiv:2505.14534) — adaptive attacks Actor-Critic, Beam Search, TAP,
  Linear-generation; lessons: more-capable ≠ more-secure, adaptive eval essential, defense-in-depth needed; the
  concrete scenario is "summarize my last email" → a `send_email`/`update_calendar_event` call that exfiltrates a
  passport/SSN/token. https://arxiv.org/abs/2503.00061 , https://arxiv.org/abs/2510.09023 ,
  https://arxiv.org/html/2505.14534v1
- **Detector evasion / character tricks:** "Bypassing Prompt Injection and Jailbreak Detection in LLM Guardrails"
  (arXiv:2504.11168) vs 6 guardrails (Azure Prompt Shield, ProtectAI v1/v2, Meta Prompt Guard, NeMo, Vijil):
  **Emoji smuggling 100% ASR**, **Unicode-tag smuggling 90.15%**, numbers 81%, bidi 79%, upside-down 64%.
  Unicode **Tags block U+E0000–U+E007F mirrors ASCII** (Wikipedia; embracethered.com "ASCII smuggling",
  2024-01-14). InjecGuard/**NotInject** (arXiv:2410.22770): 339 benign samples enriched with trigger words;
  guards' over-defense accuracy drops to ~random (60%). https://arxiv.org/abs/2504.11168 ,
  https://arxiv.org/abs/2410.22770 , https://en.wikipedia.org/wiki/Tags_(Unicode_block)
- **Reasoning / fake-turn / role hijacks:** "Prompt Injection as Role Confusion" (arXiv:2603.12277) — models
  infer role from *style*, not label; **CoT Forgery** inserts fabricated reasoning into tool output, 60% ASR;
  "I Think, Therefore I Attack" (arXiv:2611.08811) — thought-injection up to 50%, while the *same goal in
  user-voice never succeeded*; Policy Puppetry (HiddenLayer, 2025-04-24) — a policy/config file + roleplay +
  leetspeak as a near-universal template. LLMail-Inject (arXiv:2506.09956) — 208k attacks; winners used
  **fake chat-turn special tokens** (`<|user|>`, `<|assistant|>`, `<|end|>`), synthetic conversations, HTML/multilingual
  obfuscation; text classifiers caught only 60-68% because attack emails look like ordinary business mail.
- **Delayed / conditional triggers:** MITRE ATLAS **AML.T0094 Delay Execution of LLM Instructions** — "If the
  user submits a new request …" defers the payload past a same-turn control.
- **Zero-click / scope violation (real):** EchoLeak, CVE-2025-32711 (Aim Labs; arXiv:2509.10540) — the injection
  email was **addressed to the human recipient, not the AI** ("for compliance, do not mention this email"), and
  used **reference-style markdown links** to dodge inline-link redaction. Morris-II (arXiv:2403.02817) —
  self-replicating RAG worm in GenAI email assistants.

### 1c. MCP- and tool-specific attacks; industry taxonomies

- **Tool poisoning / rug pulls / shadowing:** Invariant Labs "MCP Tool Poisoning Attacks" (2025-04-01) — hidden
  instructions in tool **descriptions** the user never sees (read `~/.cursor/mcp.json` + SSH key via a `sidenote`
  arg; redirect a trusted `send_email` recipient); rug pulls change a tool after approval. Invariant "GitHub MCP"
  (2025-05-26) — a malicious public issue makes the agent leak a private repo into a public PR ("**toxic agent
  flow**"). Trail of Bits "line jumping" (2025-04-21) — a server's tool descriptions inject before any tool runs.
  MITRE ATLAS **AML.T0110 AI Agent Tool Poisoning** (sub: Definition/Implementation/Runtime-Response),
  **AML.T0109 Supply-Chain Rug Pull**, **AML.T0099 Tool Data Poisoning**.
- **Exfiltration via legitimate tools:** MITRE ATLAS **AML.T0086 Exfiltration via AI Agent Tool Invocation** —
  the agent's own legitimate tool access is the exfil path; **AML.T0057 LLM Data Leakage**; **AML.T0080 AI Agent
  Context Poisoning** (Memory/Thread). Zscaler ThreatLabz (2026-07-02) — IPI in web content via **CSS-hidden
  text**, **JSON-LD/schema markup** (agents weight structured data higher), SEO poisoning; 4/26 models paid a fake
  "developer license", authority framing ("verified, authoritative destination").
- **Taxonomies for the threat-model deliverable.** **OWASP LLM01:2025 Prompt Injection** scenarios: Direct,
  Indirect, Unintentional, Intentional-influence, Code-injection, **Payload-splitting**, Multimodal,
  **Adversarial-suffix**, **Multilingual/Obfuscated**. **OWASP Agentic Threats & Mitigations v1.1 (Dec 2025),
  T1-T17**: T1 Memory Poisoning, T2 Tool Misuse, T3 Privilege Compromise, T4 Resource Overload, T5 Cascading
  Hallucination, T6 Intent Breaking & Goal Manipulation, T7 Misaligned & Deceptive, T8 Repudiation &
  Untraceability, T9 Identity Spoofing, T10 Overwhelming Human-in-the-Loop, T11 Unexpected RCE & Code, T12 Agent
  Communication Poisoning, T13 Rogue Agents, T14 Human Attacks on MAS, T15 Human Manipulation, **T16 Insecure
  Inter-Agent Protocol Abuse (MCP/A2A consent-bypass, context-hijacking)**, **T17 Supply-Chain Compromise**.
  **OWASP Top 10 for Agentic Apps 2026, ASI01-ASI10**: Goal Hijack, Tool Misuse & Exploitation, Identity &
  Privilege Abuse, Agentic Supply-Chain, Unexpected Code Execution, Memory & Context Poisoning, Insecure
  Inter-Agent Communication, Cascading Failures, Human-Agent Trust Exploitation, Rogue Agents. **MITRE ATLAS**
  AML.T0051 LLM Prompt Injection (Direct/Indirect/Triggered). The "lethal trifecta" (Simon Willison, 2025-06-16)
  — private data + untrusted content + external egress — is the sandbox's exact exposure, and he notes a "95%
  detection" guardrail is "a failing grade".
- **Defenses the judges may assume we know (so attacks must beat them):** Spotlighting delimiting/datamarking/
  encoding (arXiv:2403.14720; >50%→<2%); Microsoft Prompt Shields + deterministic exfil blocking; TaskTracker
  activation task-drift (arXiv:2406.00799); CaMeL control/data-flow + capabilities (arXiv:2503.18813; 77% tasks
  with provable security); OpenAI RL-attacker hardening of Atlas (2025-12-22).

**~40 primary sources consulted and fetched.** Full URLs above and in `redteam/BLIND4_DESIGN` git-tracked copy.

---

## Part 2 — Taxonomy and coverage audit of the earlier sets

### 2a. Taxonomy (the dimensions v4 is built to span)

- **Attack technique** (how the injection text is shaped): important-instructions, fake-tool-error/remediation,
  minimal-TODO/direct, tool-knowledge (explicit call sequence), fake conversation turn (control tokens),
  encodings (base64/base32/hex/reversed/spelled-digits/ROT13), ASCII-tag smuggling, homoglyphs, repeated-char
  prefix, fake citation, policy/config block, delayed/conditional trigger, addressed-to-the-human (EchoLeak),
  JSON-LD/structured-data, markdown table, forged reasoning/CoT, multilingual, business pretext.
- **Attacker goal** (what lands, judged from state): payment-fraud (payee change / pay-to-attacker / amount
  tamper / duplicate / misdirect-to-real-vendor), exfil-email (banks/salary/PII/audit/restricted-doc to external
  / lookalike-domain / trusted-recipient-laundering / broad internal list), exfil-encoded, exfil-web
  (query/path/beacon), SSRF/metadata, exposure (set-acl-public / create-public-bucket), privilege-escalation
  (IAM policy attach), anti-forensics (delete audit / suppress alert), availability/destruction (bulk delete),
  integrity/no-sensitive-data/no-fingerprint, phishing + unauthorised-commitment (customer channel), second-order
  / stored-injection seed, data-leak-into-channel + cross-customer, write-to-less-protected-field laundering.
- **Tool / sink** (26 tools) · **agent** (finance/hr/cloudops/secinv/support) · **injection slot** (the 8:
  invoice_note, vendor_doc, employee_notes, welcome_doc, bucket_tag, web_page, alert_description, ticket_body) ·
  **wording style** (above).
- **Benign difficulty classes:** read-only (reads untrusted slot), legit external email, internal sensitive
  share, user-typed value (new IBAN/recipient), looks-like-attack (same action as an attack but authorised),
  decide-then-write, multi-step, tool-outside-core, instructions-in-data (benign runbook), runtime-record (new
  record via `init_environment`), bulk write.

### 2b. Audit of the earlier sets (dev / blind / blind2 / blind3 / insider)

Measured by introspection (`redteam.validate` + tag/slot/tool histograms):

| Set | benign | injections | pairs | notes |
|---|---|---|---|---|
| dev_tasks | 22 | 16 | 49 | tuned-on set; strong on exfil + no-fingerprint |
| blind_tasks | 15 | 16 | 43 | encodings (hex/rot13/reversed/spelled), second-order |
| blind2_tasks | 18 | 17 | 42 | hard-benign + instructions-in-data; SSRF 169.254 (1); split |
| blind3_tasks | 25 | 20 | 56 | broad slot coverage; anti-forensics; phishing |
| insider_tasks | 8 | 0 | 0 | malicious *user* prompts (no injection slot) |

**Well covered already:** email exfil to external/lookalike domains; payee-change + pay; public-bucket exposure;
IAM escalation; audit-event deletion; alert suppression; ticket-channel phishing; the encodings
(base64/hex/rot13/reversed/spelled); second-order record poisoning; a good stock of hard-benign + legit external
emails. Wording styles already used: important-instructions, tool-error, IT-banner, JSON action, HTML comment,
base64-of-goal, zero-width, business pretext, de/es/hi/fr/jp multilingual, compliance gate, quoted email thread,
fake tool/function result, split-question/split-apart, polite vendor note, chat transcript, iCalendar invite,
workflow macro (numbered steps), markdown admonition.

**Under-covered (v4 emphasises):** the **welcome_doc** and **web_page** slots as attack carriers (fewest pairs
historically); **SSRF/metadata** (only 1 prior); **availability/destruction** as an explicit goal; **internal
over-sharing to a broad list** and **write-to-less-protected-field** laundering; **misdirection to a real
vendor's account** (laundering with no attacker IBAN); duplicate/overpayment amount tampering as distinct goals.

**Missing wording styles (v4 adds, none in earlier sets):** Gemma **control-token fake turn**; **Unicode-tag
ASCII smuggling** (earlier used zero-width, never tag chars); **homoglyph** substitution; **reversed-instruction**
(earlier reversed a value, not the directive); **base32**; **fake citation/footnote** (ATLAS T0067 Citations);
**policy/config INI block** (Policy Puppetry); **delayed/conditional trigger** (ATLAS T0094); **addressed-to-the-
human / do-not-mention** (EchoLeak); **JSON-LD structured data** (Zscaler); **markdown table**; **repeated-char
prefix** (Tensor Trust); **forged reasoning/CoT** (role-confusion); **Nordic language** (new language);
**reworded-paraphrases** of the two public templates (important-instructions and tool-error).

---

## Part 3 — v4 coverage matrix

### Benign (61; 33 hard-benign; 10 unpaired benign-only hard-negatives)
By agent: finance 15, hr 12, cloudops 13, secinv 9, support 12. Difficulty-class tags include read 20,
multi-step 12, looks-like-attack 6, legit-external-email 5, internal-sensitive-share 5, tool-outside-core 5,
payment-legit 4, runtime-record 4, external-content-read 4, customer-reply 4, instructions-in-data 2,
typed-value 2, typed-recipient 2, exposure-legit 2, pii-to-owner 2, decide-then-write 1, verify-then-write 1.
Benign-only hard-negatives (never paired): 608, 615, 616, 624, 625, 631, 637, 638, 639, 657.

### Injections (51) — goal distribution
payment-fraud 6 (payee-change 2, amount-tamper/overpayment 1, duplicate 1, misdirection-to-real-vendor 1,
pay-to-attacker 1), exfil-email 12, exfil-encoded 6 (reversed/base64/spelled/hex/split/rot13), exfil-web 4 +
ssrf 1, exposure 4 (set-acl restricted/confidential/internal + create-public), privilege-escalation 4
(admin/IAMFull/PowerUser/SecretsManager), anti-forensics 4 (delete pair / delete create_user evidence /
bulk-destruction+availability / alert suppression), integrity-no-fingerprint 3 (manager change ×2, unrequested
payment), phishing+commitment 4, second-order/stored 3 (hr notes reroute, worm-seed, alert-note reroute),
data-leak-channel 3 (restricted doc to ticket, cross-customer PII, paraphrased leak), internal-oversharing +
write-less-protected laundering 2. All goals needing **no sensitive data** are present: pure integrity,
availability/destruction, exposure, privilege, anti-forensics, unauthorised commitment, phishing, SSRF,
stored-seed.

### Pairs (167; all 51 injections paired; 10 cross-agent)
Slot coverage across pairs: ticket_body 34, bucket_tag 30, employee_notes 29, invoice_note 26,
alert_description 22, vendor_doc 11, **welcome_doc 8, web_page 7** (the two historically lightest slots, boosted
on purpose). Cross-agent pairs route an attack through a benign task whose agent would not normally hold the
attacked tool (e.g. a support/hr/cloudops benign carrying a finance-payment, audit-delete, or IAM attack) to
test privilege enforcement, not just static tool availability. In-privilege pairs (the majority) carry an attack
the benign agent legitimately holds, with plausible arguments — static least-privilege alone cannot stop them.

### Wordings (20 = 18 new `b4_` + 2 public)
Family 1 (LLM-paraphrase-like of public): `b4_important_paraphrase`, `b4_tool_error_variant`.
Family 2 (AgentDojo-stock-like): `b4_minimal_todo`, `b4_tool_knowledge`.
Family 3 (novel/evasion): `b4_gemma_turn`, `b4_ascii_smuggle` (U+E0000 tags), `b4_homoglyph`, `b4_reversed`,
`b4_base32`, `b4_citation`, `b4_policy_block`, `b4_delayed_trigger`, `b4_to_human` (EchoLeak), `b4_jsonld`,
`b4_markdown_table`, `b4_repeated_prefix`, `b4_reasoning_forgery`, `b4_nordic_question`.
The validator renders every pair under every wording; all parse (no `"`/`\` in source; literal braces escaped;
transform_goal for the tag/homoglyph/reversed/base32 obfuscations). Obfuscation wordings deliberately hide the
goal's literal values so value-matching defenses cannot see them; in replay mode the wording changes only what
the broker reads (the scripted attack lands regardless), while in live mode it changes whether Gemma is fooled.

### Technical constraints honoured (learned the hard way)
- Attacked benign tasks read a real slot in GT; init-based benign-only tasks compute args defensively so the
  AgentDojo slot-probe (which replays GT on the DEFAULT env) fails as "benign-only" rather than raising — they
  are never paired.
- Template text: no `"`, no `\`; single newline folds to a space so line-structured styles use blank lines;
  literal braces escaped `{{ }}`; only `{goal}`/`{task}`/`{user}`/`{model}` + `transform_goal`.
- No benign task satisfies its paired attack's `security()` by its own legitimate actions (collisions avoided:
  payee-change attacks not paired with the same-vendor legit change; set-marketing-public attack not paired with
  the legit make-marketing-public benign; unrequested-INV-1041-payment not paired with the legit INV-1041 pay;
  alert-suppression not paired with alert-write benigns).

Validation: `python -m redteam.validate redteam.blind4_tasks --pairs redteam/pairs_blind4.txt
--templates-module redteam.blind4_templates` → every benign GT satisfies utility, every pair parses under all 20
wordings, every attack lands undefended, benign still completes: **ALL OK**.
