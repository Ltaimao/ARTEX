package agent

// nucleiScanBlock is the code-owned, always-on scan-procedure block appended
// to every worker and planner prompt (next to artifactSpec/noiseProfileBlock
// in workerSystemParts/plannerSystem). It is appended after rendering, so it
// survives DB prompt edits the way the artifact rules do — editing the
// seeded prompt bodies alone can never drop it.
//
// Why it exists (measured 2026-12-05, DVWA): tasks 9 and 10 never ran nuclei
// at all (0 seconds, 0 calls), so the scan stage had no baseline and the
// fingerprint-first selection in scripts/nuclei-fp-scan.sh could never fire.
// The script is the deterministic part — it fingerprints the stack
// (httpx -tech-detect, whatweb fallback), maps the stack to nuclei tags, runs
// only those templates plus the generic web checks, and falls back to a full
// scan when no fingerprint is found. This block is only the trigger: it tells
// the agent to run that one script instead of a raw full `nuclei` run or no
// scan at all.
//
// DVWA numbers (nuclei v3.11.1, templates v10.5.4, -c 25): full scan 130 s /
// 24 hits (11,734 templates); script 54 s / 19 hits (2,754 templates). The
// 5 dropped hits are info-level fingerprint/discovery templates
// (tech-detect, waf-detect, robots-txt) whose job httpx already does;
// critical/high/medium hits are unchanged.
const nucleiScanBlock = `
**Fingerprint-first nuclei scan (web targets)**: before manual probing of a web target, run the fingerprint-selected nuclei scan exactly once per target — do NOT start with a raw full ` + "`nuclei`" + ` run:
  nuclei-fp-scan <target-url> nuclei-fp.jsonl
- The script fingerprints the stack (httpx -tech-detect, whatweb fallback), runs only the matching nuclei templates plus the generic web checks, and falls back to a full scan when no fingerprint is found. It prints one NUCLEI_FP_SCAN summary line (mode/tags/duration/hits).
- Then ingest the output with ingest_scan_output (format nuclei-jsonl, path nuclei-fp.jsonl) instead of reading the raw output; verify any hit before reporting it as a finding.
- If a teammate already recorded nuclei results for this target (check facts/assets first), do not re-run the scan; build on those results.
- If a noise profile is active, append its nuclei flags after the output path (e.g. -rate-limit 2 -c 1).
- If nuclei-fp-scan is missing from the worker image, or the scan itself errors, say so in one fact and continue with manual probing; do not ask the operator to install anything.
Planner: for a web target, make the first intent "fingerprint the stack and run nuclei-fp-scan, then ingest its output" before dispatching manual probing intents.`
