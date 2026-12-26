# Verified results
- Vite production build passed, using React/Tailwind and bundled source.
- 5 Node data unit tests passed: validated preferences, combined filters, unavailable-score abstention, fixture counts, report provenance.
- Playwright Chromium smoke test on standalone offline HTML passed: three themes, persisted panel visibility after reload, reset, severity filter, evidence drawer, ML threshold, firmware switch, JSON download, offline cloud state, responsive mobile navigation; no JavaScript page errors. Desktop and mobile screenshots included.
- Browser smoke test can be rerun with Python Playwright and an installed Chromium: from the project root execute python tests/browser_smoke.py (set CHROMIUM_EXECUTABLE if needed).
- Existing Python dashboard's 10 tests and model notebook were previously validated. They are bundled separately, not invoked from web UI.
- Not verified: authenticated Supabase requests/RLS on a live project, live extraction, real dataset inference, real-world model performance. Public deployment intentionally not attempted.
