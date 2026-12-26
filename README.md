# FIRM-TRACE

[Open the private dashboard](https://firm-trace-obsidian-26.fitconch8.chatgpt.site)

The root contains the complete static website for AICUXORA PS-06. PS06_Graphite retains the earlier project. The private site is hosted separately. Pushing to GitHub does not automatically deploy changes.

## Local preview

Run `python3 -m http.server 8080 --bind 127.0.0.1` from the repository root and open http://127.0.0.1:8080/ in a modern browser. No dependencies, API keys or sign-in are needed locally.

## Checks

Run `python3 verify.py` to check the website against SHA256SUMS and reconcile the recorded results. If installed, Node checks JavaScript syntax and FFmpeg decodes both videos. Regenerate SHA256SUMS after intentional edits.

1. On Overview, play the walkthrough, jump to Inventory and switch themes during playback.
2. In Analysis, select a release and check that its filter persists in Evidence.
3. Search for a candidate, open the evidence details and export the filtered CSV.
4. In Reports, check the selected release and use the browser print dialog for PDF.

## Scope

This is a recorded assessment of two TP-Link Archer C2 v3 releases with an EPSS snapshot dated 22 December 2026. It does not scan new uploads or run live inference. Candidate matches require analyst review. The overview walkthrough covers both releases.

For static hosting, serve only the ten website files listed in SHA256SUMS. Keep the assessment private unless sharing is authorized.
