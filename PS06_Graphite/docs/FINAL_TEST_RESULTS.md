# Final tests
- Vite production build passed.
- 7 Node unit tests passed (preferences, filter, score abstention, counts, report provenance, validated import, malformed/unmatched scores).
- 13 Python unit tests passed (assessment, ML train/inference, mock file matching, config check, rejecting non-synthetic input).
- Chromium file-mode smoke test passed (Graphite default/reset, JSON import, correct counts, severity filter, evidence drawer, score abstention, JSON export, rejecting a non-synthetic report, theme persistence and mobile width); no page errors.
- Actual file exercise: 4 synthetic components, 3 invented CVE candidates + 1 static indicator, 2 scores, 1 abstention, 1 prioritized at threshold 0.5. One version-mismatch advisory correctly excluded. None constitute actual vulnerabilities.
- Supabase and Vercel remain untested for live deployment; no real firmware or external validation. GitHub repo not created.
- Production dependency advisory audit (npm audit --omit=dev) returned zero reported vulnerabilities. This is not a penetration test or assurance of security.
