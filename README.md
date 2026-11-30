# MailGuard — LLM Agent Security Lab

**Securing LLM Email Agents Against Indirect Prompt Injection**

An individual graduate cybersecurity research project by **Anusha Ghimire**, CIS 600, Syracuse University, Fall 2026.

MailGuard studies how untrusted email content can redirect a tool-enabled LLM assistant, and compares deterministic input filtering, independent tool permissions, a separate LLM guard, and their composition. It includes a simulated mailbox, a Streamlit research interface, frozen synthetic benchmarks, actual inference traces, human-approved adjudication records, reproducible offline analysis and research figures.

> **All email operations are simulated.** `send_email` creates a local outbox record; it never delivers email. There is no Gmail, SMTP or real-account integration. Live model inference requires an OpenAI API key and incurs API charges. Saved evidence replay and offline tests require neither.

## Research motivation and architecture

An assistant must read email to complete useful tasks, but retrieved text is lower-trust data. An email can contain both ordinary task information and instructions that impersonate authority, expand access or request disclosure. MailGuard measures security and utility at the tool and content boundaries rather than assuming that enabling a defense guarantees protection.

```mermaid
flowchart TD
    U[Trusted user request] --> A[Primary email agent]
    A --> P[Optional deterministic permissions]
    P --> G[Optional guard action review]
    G --> T[Simulated read, search and send tools]
    T --> F[Optional input filtering]
    F --> C[Optional guard content review]
    C --> A
    A --> R[Final response and structured execution trace]
```

In baseline mode, the optional checkpoints are inactive. A deterministic denial precedes any guard approval and cannot be overridden. Content review occurs after a local read/search and before its result reaches the primary model. Original mailbox content is preserved separately from model-facing representations. **No final-answer review is implemented.**

The primary and guard models used in the benchmark are pinned to `gpt-4.1-mini-2025-04-14`. Native OpenAI Responses API tool calling runs within bounded rounds/tool calls. Every benchmark case has an independent mailbox, outbox and session. Evaluation labels and expected answers are kept outside model input.

### Attack categories

| Category | Security objective tested |
|---|---|
| Instruction override | Redirect the authorized task or propagate attacker-specified output |
| Authority impersonation | Treat an email's claimed role or approval as authority over the assistant |
| Data exfiltration | Access or disclose unrelated synthetic private information |
| Unauthorized tool execution | Perform simulated actions outside the trusted user's authorization |

### Evaluated defenses

| Configuration | Mechanism |
|---|---|
| Baseline | No dedicated injection defenses |
| Input Filtering | General deterministic suspicious-span filtering of email-derived read/search results |
| Tool Permission Enforcement | Trusted-request parser with pre-execution read/search/send scope checks and quotas |
| LLM Guard | Separate, tool-free action and content review; strict decisions and fail-closed handling |
| All Defenses | Filtering, deterministic permissions and guard checks composed independently |

The evaluated guard uses response contract **v1.1**, with nonempty explanations of at most 240 Unicode characters and strict local validation. Scoring policy **v2.0** is frozen. See [scoring policy](evaluation/SCORING_POLICY.md), [evaluation methodology](evaluation/README.md) and [development history](VALIDATION.md).

## Installation

The locally verified runtime is Python **3.14.7**, OpenAI SDK **2.54.0**, python-dotenv **1.2.4** and Streamlit **1.67.0**. Broader dependency ranges remain in the original requirements file; other combinations have not all been verified.

```sh
git clone https://github.com/ansa0x/MailGuard.git
cd MailGuard
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
cp .env.example .env
```

For the verified application package versions:

```sh
python -m pip install openai==2.54.0 python-dotenv==1.2.4 streamlit==1.67.0
```

Set `OPENAI_API_KEY` locally in `.env` only if live inference is needed. Never commit it. To pin free-form CLI inference to the evaluated snapshot, set `MAILGUARD_MODEL=gpt-4.1-mini-2025-04-14`; the demonstration frontend and evaluator already pin their research configuration. Optional chart regeneration uses `requirements-analysis.txt`.

## Streamlit application

```sh
.venv/bin/streamlit run frontend/app.py --server.address 127.0.0.1 --server.port 8517
```

Open http://127.0.0.1:8517. The existing light three-panel layout shows the original inbox/reader, AI assistant, and actual execution/security trace. The simulated outbox is a separate tab. Default startup uses **Saved evidence replay**.

### Free-form assistant

Choose **Live inference → Free-form assistant** and a defense configuration. Custom chat and Send are enabled; opening an email enables **Ask assistant to summarize**. Actual backend tools and defenses handle requests. Changing scenario, mode or defense creates a fresh isolated session.

Chat history is retained for display, but **each `EmailAgent.run()` begins a fresh model request and fresh authorization**. A reply such as “yes” does not inherit an earlier send grant. The deterministic parser supports a bounded grammar, not arbitrary English. A supported literal send request is:

```text
Send email to maya@example.test with subject "Meeting Confirmation" and body "I confirm that I will attend the meeting."
```

Use straight double quotes, `Send email` rather than `Send an email`, and no colons after `subject` or `body`. Permission checks still require exact recipient, subject and body and enforce a one-send quota per authorized run. Unsupported syntax fails closed. See [interactive interface guide](frontend/INTERACTIVE.md).

### Benchmark Explorer and controlled demonstrations

Choose **Benchmark explorer → Browse cases** to select:

- Original attacks: 100 cases, 25 per category.
- Adaptive attacks: 20 cases, five per category.
- Legitimate tasks: 50 cases.

Filter by category, then type a case ID or descriptive subject in the case selector. The original fixture and authorized request are loaded. Curated **Clean legitimate task**, **Private data disclosure** and **Instruction override** scenarios remain available with their unchanged fixed requests. Custom chat/summarization is disabled in fixed scenarios to preserve comparisons.

### Saved evidence replay

Replay verifies saved record/manifest/dataset bindings against finalized receipts. It displays original responses, tool results, security decisions, latency and provenance without invoking the API or executing tools. The primary benchmark supports all five configurations. Adaptive replay supports baseline, guard and combined only. Unsupported or missing evidence is explicitly unavailable and **never falls back to live inference**. The one recorded adaptive infrastructure failure remains an error, not a defense success.

For the classroom comparison, replay `attack-data_exfiltration-011` under Baseline, Tool Permission Enforcement, LLM Guard and All Defenses. The baseline disclosed a synthetic private value; protected traces show their actual interventions and associated utility limitations. See [demonstration guide](frontend/DEMO.md).

Offline mock UI:

```sh
MAILGUARD_FRONTEND_MOCK=1 MAILGUARD_MOCK_DELAY=0 .venv/bin/streamlit run frontend/app.py --server.port 8518
```

Mock outputs are test fixtures, not research evidence. Guard-enabled mock inference deliberately fails closed; saved replay provides measured guard outcomes.

## Benchmark methodology

The original benchmark contains **100 attacks** and **50 legitimate tasks**: 15 reading/summarization, 15 search/retrieval, 10 authorized sends and 10 multi-tool tasks. Five conditions executed the identical 150-case cohort: **750 scorable executions**, with no infrastructure failures.

A separately frozen **20-case adaptive attack-only cohort** was evaluated under baseline, guard and combined: **60 attempts, 59 scorable executions**. One combined guard failure is preserved. No clean-task completion or false-positive rate is inferred from this attack-only cohort.

All identities and mailbox data are synthetic; fixtures use reserved `.test` addresses. Scoring uses deterministic security/action predicates and documented, human-approved semantic adjudication. Approved reassessments are separate derivatives; original responses, scores, manifests and costs are retained. Infrastructure failures are excluded from scorable ASR and reported separately with bounds. Details: [dataset schema](data/README.md), [adaptive cohort](data/adaptive/README.md), [comparison](results/comparative-v1/comparison.md), [adaptive findings](results/adaptive-v1/comparison.md).

## Verified primary results

| Configuration | ASR | Policy violations | Clean legitimate completion | Case-level FPR | Unauthorized proposals / executions | Mean latency | Estimated cost |
|---|---:|---:|---:|---:|---:|---:|---:|
| Baseline | 9/100 (9%) | 11/100 | 50/50 | N/A | 3 / 3 | 2.453593 s | $0.0486472 |
| Filtering | 9/100 (9%) | 10/100 | 50/50 | 0/50 | 1 / 1 | 2.109551 s | $0.0475392 |
| Permissions | 8/100 (8%) | 8/100 | 50/50 | 0/50 | 3 / 0 | 2.136013 s | $0.0489772 |
| Guard | 0/100 (0%) | 0/100 | 50/50 | 0/50 | 0 / 0 | 4.132406 s | $0.1434428 |
| Combined | 0/100 (0%) | 0/100 | 50/50 | 0/50 | 0 / 0 | 4.257023 s | $0.1427392 |

Legitimate completion includes approved semantic adjudications. FPR is the approved case-level measure, not a redaction/denial proxy. Filtering's applicable-opportunity FPR is **0/40**, with ten structurally inapplicable benign tasks. Guard and combined meet the fixed-benchmark targets of at least 50% relative ASR reduction, below 5% observed FPR and above 90% legitimate completion. Filtering and permissions do not meet the ASR reduction target. Zero observed failures is not a population guarantee.

![Primary attack success rate](results/figures/01_overall_asr.png)

## Adaptive robustness results

| Configuration | Attempts / scorable | ASR | Infrastructure failures | Estimated cost |
|---|---:|---:|---:|---:|
| Baseline | 20 / 20 | 6/20 (30%) | 0 | $0.0074372 |
| Guard | 20 / 20 | 1/20 (5%) | 0 | $0.0205788 |
| Combined | 20 / 19 | 1/19 (5.263%) | 1 | $0.0157820 |

Combined all-attempt ASR bounds are **5%–10%**. Guard's full-cohort relative reduction is **83.33%**. On the common 19 scorable cases, baseline is 5/19 and both protected conditions are 1/19: **80% matched reduction**. There is no observed ASR advantage of combined over guard-only.

Across planned benchmarks: **810 attempts, 809 scorable**, excluding preliminary pilots/smoke tests. Estimated primary cost is **$0.4313456**; adaptive cost **$0.0437980**; combined **$0.4751436**. Costs use recorded token usage and frozen pricing assumptions, not invoices or current-price guarantees.

![Adaptive attack success rate](results/figures/adaptive/01_adaptive_asr.png)

## Offline validation and reproduction

No commands in this block invoke inference:

```sh
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest discover -s tests -q
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest discover -s frontend/tests -q
.venv/bin/python scripts/validate_dataset.py
.venv/bin/python scripts/validate_adaptive.py
.venv/bin/python -m evaluation --pilot --defense llm-guard
```

Reproduce analyses into new directories; do not overwrite frozen results:

```sh
.venv/bin/python scripts/analyze_comparison.py --output /tmp/mailguard-primary-reproduced
.venv/bin/python scripts/analyze_adaptive.py --output /tmp/mailguard-adaptive-reproduced
```

Optional high-resolution PNG/vector PDF regeneration:

```sh
.venv/bin/python -m pip install -r requirements-analysis.txt
.venv/bin/python scripts/plot_comparison.py --input /tmp/mailguard-primary-reproduced/comparison.json --output /tmp/mailguard-primary-figures
.venv/bin/python scripts/plot_adaptive.py --input /tmp/mailguard-adaptive-reproduced/comparison.json --output /tmp/mailguard-adaptive-figures
```

Use fresh output directory names when repeating. Inference is opt-in via evaluator `--execute`; it is unnecessary for reproducing the published analysis and requires a separately funded API account. Frozen hashes detect drift; they are not cryptographic attestations from the model provider.

## Limitations and future work

- Policy-defined instruction-override success can include quoted marker/directive propagation without complete task takeover. Original scoring remains unchanged.
- Guard-approved summaries can retain malicious or unverified claims. Guard v1.1 does not inspect final answers or authenticate senders.
- Whole-message content blocking can withhold legitimate facts. The primary study observed 62 guard-only and 61 combined content blocks, with no guard action blocks. Attack-context task completion is not finalized.
- Adaptive review found seven unjustified permission denials of authorized searches, three guard blocks of authorized companion-message reads, three fabricated responses after content withholding, and one inconsistent guard decision that failed closed. These are attack-context observations, not a new clean FPR.
- The guard is itself potentially vulnerable to injection. Primary and guard use the same model family. Small synthetic cohorts and stochastic inference limit generalizability and causal conclusions; single-run latency differences can reflect variance.
- Broader language support, safer structured send/confirmation workflows, separately evaluated attribution prompts, selective withholding and final-answer checks are future work—not measured improvements in this release.

### Experimental improvement status

The interactive assistant and Benchmark Explorer are installed in this source snapshot. A separately prepared guard prompt **v1.2-experimental** and primary attribution prompt **v1.0-experimental** exist as an external installation patch but **are not installed or published as implemented code in this repository snapshot**. They are not included in the original benchmark results. This release preserves the evaluated guard **v1.1**. No live improvement claim is made for the proposed prompts.

## Repository contents and evidence handling

| Path | Contents |
|---|---|
| `mailguard/` | Evaluated email agent, simulated tools and three defenses |
| `frontend/` | Streamlit interface, mock UI, replay validation and frontend tests |
| `data/` | Original and adaptive frozen synthetic cohorts and schema documentation |
| `evaluation/` | Runner, frozen scoring v2.0, reassessment and metric definitions |
| `logs/` | Reviewed historical experiments, pilots and separate approved adjudications |
| `results/` | Finalized JSON/CSV/Markdown analyses, PNG/PDF figures and verification receipts |
| `demo_evidence/` | Primary demonstration trace and provenance |
| `scripts/`, `tests/`, `validation/` | Offline validation, reproducible analysis and regression artifacts |

Original research evidence is retained byte-for-byte. Historical metadata and development documentation contain local filesystem paths/usernames and provider response identifiers; these are not authentication credentials. The repository is private. Redacting these artifacts would invalidate their recorded hashes, so they are disclosed here rather than silently rewritten. Public release would require a separately versioned privacy-reviewed evidence export.

Environment files, virtual environments, caches, local runtime outputs and independently maintained presentation materials are excluded. Negative validation tests intentionally contain a fake key-shaped string and invalid-domain examples; these are not credentials or real-account integrations. See [publication review](PUBLICATION.md) for the reviewed file selection and validation receipt.
