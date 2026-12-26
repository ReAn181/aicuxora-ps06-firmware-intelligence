# PS-06 — Firmware Intelligence Command Center
A customizable local React + Tailwind dashboard built on the prior PS-06 synthetic assessment exports. All data is synthetic and model scores are precomputed; there is no live scanner.
## Quickest presentation
Open the standalone HTML deliverable directly in a modern browser (no install). If browser file restrictions occur, serve it using `python -m http.server 8000 --bind 127.0.0.1` and open localhost:8000.
## Editable development version
Install Node.js 22+ and open this folder in VS Code:
```sh
npm ci
npm run dev
```
Open the localhost URL shown. `npm run test` runs unit tests. `npm run build` makes dist/; `npm run preview` serves dist.
## Customize
Click the sliders icon or Customize dashboard in sidebar: switch Midnight SOC, Executive Light or Graphite; pick accent; set title/team, density, default version, panel visibility and ML threshold. All settings persist in browser localStorage, can be reset, and can be exported to JSON. Threshold only affects UI triage, not trained model performance. Finding explorer supports search, severity filtering and CVSS sorting; select rows for evidence. Reports exports selected firmware JSON.
## Optional Supabase — NOT configured now
Keep local unless dedicated project is approved. Review backend/schema.sql, apply only to dedicated staging after approval; test RLS with two accounts and anonymous user; run security advisors. Copy .env.example to .env.local, set dedicated URL and publishable key, restart dev server. Never use a service-role key. Create test users via approved Auth configuration. Data & integration permits sign-in/prefs sync; Reports permits saving and listing synthetic reports. Cloud adapter is implemented but integration is not live-tested. No real reports are accepted by this schema.
## Python
The prior local Python/Streamlit project is preserved independently in python_pipeline/. Follow its README to train models and run its full prototype. The web UI consumes the prior synthetic export, not live Python inference.
## Deployment
Private GitHub repo lookup returned unavailable (404); no unrelated repository was changed. Do not publish publicly. Vercel project from previous turn remains paused. To deploy later from a private repo, verify preview protection first.

## Final Graphite presentation
Open PS06_Graphite_Dashboard.html (Graphite default) or run local Vite. See docs/FINAL_DEMO.md for the walkthrough. Import demo_files/DEMO_FILE_01_assessment.json in Data & integration. Use python_pipeline/run_file_demo.py to regenerate it from the supplied invented manifest and advisory list. Real/authorized reports are rejected by this browser demo; it is not a live scanner.
