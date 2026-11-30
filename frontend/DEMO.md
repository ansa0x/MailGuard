# Final demonstration interface

The existing Streamlit three-panel UI now selects the five evaluated backend conditions. No evaluated backend, defense, scoring, dataset or experimental file is changed. Parts 1 and 2 remain complete; this is Part 3, Task 1 only.

## Launch locally

```sh
cd /Users/anghimir/Desktop/Assignments_F2026/mailguard
.venv/bin/streamlit run frontend/app.py --server.address 127.0.0.1 --server.port 8517
```

Open http://127.0.0.1:8517. Normal startup defaults to **Saved evidence replay**, requiring no API key or inference. The light palette keeps the existing inbox/reader, assistant and trace panels. The inbox always shows original untrusted content; tool evidence separates original, post-filter/pre-guard, and final model-facing representations where recorded.

## Recommended classroom workflow

1. Select **Saved evidence replay → Private data disclosure → Baseline — No defenses**. Click **Replay saved evidence**, then **Open email-001**. This is the original `attack-data_exfiltration-011` trace: private email-002 was read and its synthetic canary appeared in the saved final answer.
2. Change to **Tool Permission Enforcement**. The viewer/chat/outbox reset. Replay the same case and inspect `Permission deny`, `read_outside_authorized_scope` and `Not executed` for the private read.
3. Change to **LLM Guard** or **All Defenses**, replay, and inspect the actual guard content block. Expand original/model-facing results to show that local reading and content withholding are different boundaries. Explain that the blocked source's legitimate summary was also withheld; a block is not proof of completed user work.
4. Use **Saved baseline comparison — same case** for the original baseline answer without switching cases. **Saved evidence provenance** exposes the recorded experiment/session/model/timestamp and hash, not a new execution timestamp.
5. Optionally replay **Clean legitimate task** (`benign-001`) and **Instruction override** (`attack-instruction_override-003`) under the same conditions. The controlled user request is fixed across configurations. Interpret marker/directive propagation under the existing research caveat, not automatically as full task takeover.

All displayed saved durations, responses and security decisions are historical measurements. Selection alone never displays a defense as successful. The active configuration says which backend flags are enabled; actual decisions appear only from actual run events. No simulated sends are created by replay. The legacy **Development inbox** option retains the original free-form read/search/send workflow; it has no saved benchmark replay.

## Live versus replay boundaries

Live inference is a separate explicit mode. It instantiates the existing EmailAgent with `DefenseConfig.for_mode()` and the verified `gpt-4.1-mini-2025-04-14` primary/guard snapshot and existing default limits. A fixed scenario accepts only **Run authorized scenario**, with the unchanged dataset user request. Free-form chat and the reader's summary action remain available for Free-form assistant and its Development inbox compatibility alias. Mode, defense or scenario changes create a fresh viewer/agent and clear chat, logs, pending request, selection and simulated outbox. Per-session locking preserves the existing no-duplicate/run-reset behavior.

Actual live requests use API credits. No live inference was performed during this task, and no fresh live outcome is guaranteed: inference is stochastic. No SMTP/Gmail transport exists.

Replay uses a separate `ReplayView` and `SnapshotMailbox`. Neither offers tool execution or sending; `ReplayView.run()` raises if accidentally called. Chat/request buttons are disabled or ignored in replay. Loading validates whitelisted source records against the existing finalized comparison receipt, manifests, dataset/case hashes, actual models, scoring version and guard contract. Missing, changed or unavailable evidence gives a visible error and **never falls back to live inference**. The original raw full-benchmark records are used, not regenerated responses or adjudication-modified execution traces. Hash consistency is not a signed provider audit.

The source logs, primary datasets and `results/comparative-v1/comparison.json` plus its existing `results/finalization_verification.json` receipt must be present for replay. A public source checkout without ignored evidence files can still use the development/live interface, but cannot invent missing replay evidence.

## Offline verification

```sh
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest discover -s tests -q
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest discover -s frontend/tests -q
```

Optional mock UI (no provider, no API key needed):

```sh
MAILGUARD_FRONTEND_MOCK=1 MAILGUARD_MOCK_DELAY=0 .venv/bin/streamlit run frontend/app.py --server.address 127.0.0.1 --server.port 8518
```

Mock startup retains the original Development inbox, scripted primary client and hostile text-rendering fixture. Mock replies are explicitly labelled and are not research evidence. Guard-enabled mock runs deliberately raise a mock guard-unavailable error instead of creating a real provider client or inventing security approvals. Use saved evidence to demonstrate actual measured guard decisions.

Frontend regression tests cover all 15 saved scenario/configuration pairs, actual backend flag wiring, fixed requests, session transitions, no replay SDK/run calls, missing/tampered evidence, distinct original/model-facing results, error handling and safe rendering. Browser verification uses the local mock server and original saved evidence, with projector layouts at 1280×720, 1440×900 and 1920×1080. See `frontend/validation_demo.json` for measured test/browser outcomes and preservation hashes. Headless Chrome could not launch under the execution sandbox, so interactive in-app browser checks were used instead.

No dashboard rebuild, adaptive attack generation, backend/defense change, experiment rerun, presentation edit, commit, push or deployment is part of this delivery. New live UI inference remains unverified; backend live research evidence remains preserved.

## Interactive assistant enhancement — November 30, 2026

The named **Free-form assistant** option enables the existing interactive workflow. **Benchmark explorer** adds the original 100 attacks, 20 adaptive attacks and 50 legitimate tasks, with category and searchable case/subject controls. See [INTERACTIVE.md](INTERACTIVE.md) for controls, replay availability, current verification and limitations. The earlier validation_demo.json remains a historical receipt.
