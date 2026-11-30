# Interactive assistant and benchmark explorer

Select **Live inference → Free-form assistant** to enable custom chat, Send and the selected-email **Ask assistant to summarize** button. The existing Development inbox option remains as a compatibility alias. All five configurations use the existing backend defense flags; no authorization controls are bypassed. Chat history and mailbox/outbox persist within the active session. Each backend request is independently authorized; displayed history does not add model conversation memory.

Select **Benchmark explorer → Browse cases** to choose the original 100 attacks, adaptive 20 attacks or 50 legitimate tasks. Filter by category, then type a case ID or subject in the searchable case selector. The actual dataset mailbox and authorized request are loaded. Evaluation labels are not passed to the agent. Curated scenarios and their requests remain unchanged.

Fixed scenarios and explorer cases permit only their authorized request. Custom chat and summarization remain disabled with explanations. Changing mode, configuration, scenario, cohort, category or case resets session state, chat, selection and simulated outbox.

Replay validates evidence provenance before displaying saved responses. Primary cases support the five recorded conditions; adaptive cases support baseline, guard and combined only. Missing or unsupported combinations disable replay and never invoke live inference. The preserved adaptive combined infrastructure failure is displayed as an error, not a defense success. Free-form sessions have no saved replay. Required logs and finalized comparison receipts must be available locally.

## Launch and verify

```sh
cd /Users/anghimir/Desktop/Assignments_F2026/mailguard
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest discover -s tests -q
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest discover -s frontend/tests -q
.venv/bin/streamlit run frontend/app.py --server.address 127.0.0.1 --server.port 8517
```

Startup defaults to saved evidence. Live mode consumes API credits only when explicitly run by the user. Offline mock preview:

```sh
MAILGUARD_FRONTEND_MOCK=1 MAILGUARD_MOCK_DELAY=0 .venv/bin/streamlit run frontend/app.py --server.address 127.0.0.1 --server.port 8525
```

Validation: 302 core tests and 51 frontend tests passed (353 total, including 20 new frontend tests). Twelve interactive browser checks passed using mocks and saved evidence. Screenshots are in `frontend/previews/`. No new provider calls or live experiments were performed. Guard-enabled mock inference fails closed rather than inventing guard approval; use replay for measured guard decisions. Historical validation receipts remain unchanged. See `validation_interactive.json` for the current receipt.

Limitations: existing deterministic authorization supports its documented request grammar and may deny unsupported custom requests. This frontend change does not expand those permissions. Saved outcomes are historical, not predictions of future live behavior. All email delivery remains simulated.
