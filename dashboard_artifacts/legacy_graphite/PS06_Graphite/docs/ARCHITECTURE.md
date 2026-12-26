# System architecture
```mermaid
flowchart LR
 A[Authorized firmware dataset A] --> B[Extraction / SBOM / scanner team]
 B --> C[Evidence-backed finding JSON]
 D[NVD / dated EPSS / KEV dataset B] --> E[Python audit and training]
 E --> F[Local model and CVE metadata]
 C --> G[Python inference and assessment]
 F --> G
 G --> H[Validated JSON adapter]
 H --> I[React / Tailwind dashboard]
 I --> J[JSON report export]
 I --> K[Local preferences]
 I -. optional authenticated sync .-> L[Dedicated Supabase Auth + RLS]
 I -. approved protected preview .-> M[Vercel]
```
## Implemented now
The frontend consumes the previous synthetic fixture export and model metrics. The bundled previous Python workflow can train and infer locally; the frontend does not execute Python, extract binaries or ingest real reports yet. UI display threshold is independent of the fixed evaluation threshold. The app is read-only for fixture data, except local preferences and report exports.
Cloud adapter: owner-scoped user auth, preferences read/write, synthetic report insert/list. RLS SQL draft restricts each user and rejects real report writes. Cloud remains disabled by default; schema has not been applied and cloud auth/RLS were not live-tested.
## Next steps
1. Collect authorized teammate outputs and dated metadata. Audit against Python contract; run the real model separately.
2. Define a versioned redacted report envelope and validated import adapter. Keep raw firmware and joblib artifacts offline. Extend only with authorized scope.
3. Create a new private repository. Push source and lockfile; exclude .env, binaries, raw firmware and private data.
4. Provision a dedicated Supabase staging project only when approved; apply SQL after review, create test users, verify anonymous access and cross-owner reads/writes are denied, check advisors.
5. Configure Vercel with Vite build, publishable-key env only if using cloud. Verify protection before preview; the existing project remains paused. Do not promote publicly.
