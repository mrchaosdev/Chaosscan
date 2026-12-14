# Scanner accuracy

An analyst trusts a finding only if it is real. A scan of a hardened site must report no vulnerability, and a scan of a vulnerable site must report every bug the scanner claims to detect, with evidence that proves it rather than suggests it.

## Sub-features

- `accuracy-no-fp`: an authorized active scan of `safe-app.mjs` reports no finding above `info`.
- `accuracy-recall`: an authenticated active scan of `vuln-app.mjs` reports every rule in its `EXPECTED` list.
- `accuracy-complete`: no active check times out. A timeout means a detector never finished, so its silence proves nothing.
- `accuracy-evidence`: each finding on the vuln app quotes something only the vulnerability could produce (a computed `rs7ci42x`, an executed `rs_upload_42`, an echoed TRACE canary, a privilege flag that was absent before the write).

## How to get to it (user POV)

- Run any authorized active scan from the Findings page or a target row, then read the findings and their evidence.
- The bench drives the same queue and worker as the UI does, through the backend API with this run's internal token.

## Driving it with chaos-verify

Preconditions:

- `doctor` exits 0 on a stack started by this run.

- **Score.** Run `chaos-verify.mjs bench`. Each run prints `errors=0 timeouts=0 ... false_positives=0 misses=0/12`.
- **Stability.** Run `BENCH_REPEATS=2 chaos-verify.mjs bench`. Both runs print the same zeros.
- **Evidence.** Open the JSON path printed under `details:`. `vulnFindings` holds each real finding with its evidence. `falsePositives` and `safeNotes` list what the safe app produced.
- **Proof.** Keep `bench/<stamp>.json` from the evidence folder.

## Gotchas

- Detectors stop at their first finding. When one rule covers several contexts (XSS in HTML and inside a JS string), the bench proves only the first one it reaches. Prove the others with a targeted scan of that route (`maxPages` 1).
- The safe app's latency jitter is kept at 0-60 ms. At 0-250 ms, `path_traversal_probe` sends roughly a thousand requests and times out even at 120 s.
- A bait route only proves a fix if it reproduced the false positive before the fix. Run the bench on the old detector once after adding new bait.
- `info` findings, such as a public `Access-Control-Allow-Origin: *`, are notes, not vulnerability claims. They are listed as `note` and do not fail the bench.
