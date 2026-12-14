# Lost-worker recovery

If the worker running a scan dies (crash, OOM, `kill -9`), the job is not lost. Its lease stops being renewed, another worker requeues it, and the scan finishes on a later attempt. A worker that lost its lease can no longer write the result.

## Sub-features

- `recovery-requeue`: a stale heartbeat requeues the job and records `requeued for attempt 2 of 3`.
- `recovery-complete`: the replacement worker completes the scan with `attempt_count = 2`.
- `recovery-dead-letter`: after `RULESCAN_JOB_MAX_ATTEMPTS` lost workers the job fails as dead-lettered. Covered by `backend/tests/db_integration.rs`, not by a journey.
- `recovery-shutdown`: SIGTERM or Ctrl+C hands the job straight back. Not driven here: Windows has no SIGTERM, so test it on Linux.

## How to get to it (user POV)

- An analyst starts a scan. The worker process dies while the scan runs. The analyst keeps watching the scan page or History, and the scan finishes anyway.

## Driving it with chaos-verify

Preconditions:

- `doctor` exits 0. The stack uses a 2 s heartbeat and an 8 s stale window.

- **Start a slow scan.** As the signed-in admin, POST `/api/scan-jobs` with target `<target>/slow` and `maxPages` 15 (each page takes 1.5 s). Run `chaos-verify.mjs journey worker-recovery`. The `scan_runs` status becomes `running`.
- **Kill the worker.** Run `chaos-verify.mjs worker kill`. The worker's process tree is gone.
- **Start a replacement.** Run `chaos-verify.mjs worker start`. Within about 10 s, `scan_progress_events` contains `requeued for attempt 2 of 3`.
- **Finish.** The scan reaches `completed` with `attempt_count = 2`, and `/?scan=<id>` shows the report with `Download JSON` enabled.
- **Proof.** Look at `worker-recovery/db-progress-events.json`, `db-scan-run.json` and `recovered-scan.png`.

## Gotchas

- The journey starts the scan with a POST from the signed-in page, not from the Findings form, so it can choose the slow path. The session and the proxy are still the real ones.
- If the scan finishes before the kill, the journey fails with `attempt_count 1`. Make `/slow` slower. Never drop the assertion.
- `worker start` refuses while the recorded worker is still alive.
