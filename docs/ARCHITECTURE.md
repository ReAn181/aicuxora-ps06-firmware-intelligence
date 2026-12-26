# Evidence flow

```mermaid
flowchart TD
  A[Recorded release findings in data.js] --> B[CVSS review policy and EPSS fields]
  B --> C[Track A candidate CSV]
  A --> D[Static Vercel assessment]
  E[Archived real CVE metrics] --> F[Track B metrics summary]
  F --> G[Recorded XGBoost comparison in Analysis]
  H[Authorised local files] --> I[Bounded ELF and regex checks]
  I --> J[Track C indicator CSV]
```

## Provenance

Track A preserves each release and CVE pair. The 22 December 2026 EPSS values come from the recorded assessment. Firmware digests can be checked separately against local originals. No new extraction or online EPSS request occurs.

Track B uses the 21 December 2026 snapshot in the archived metrics. The original split was 60/20/20 by unique CVE with seed 42. Inputs were CVSS, age and CWE. The expanded schema groups numeric fields, identity and weakness, and vector fields for future evaluation. CVE ID is metadata. The leakage guard rejects identifiers, EPSS fields, KEV status and targets. The website's text model uses a different holdout. Its scores cannot be compared directly with the tabular split.

Track C operates independently of recorded website counts. ELF01 checks the machine ID (default MIPS), ELF02 checks writable executable load segments, ELF03 flags executable GNU stacks and ELF04 marks missing stack declarations. The regex fallback and optional YARA rules cover credential markers, debug services, persistence, retrieval, obfuscation, destinations and privilege anomalies. Legitimate update scripts may trigger several indicators. Review context before escalation.
