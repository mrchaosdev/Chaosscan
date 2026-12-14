# Scan from the home page

On the Findings page (`/`), the analyst types a URL, picks a testing standard, and chooses `Run`. A progress band follows the scan until the report fills the page, and the scan appears in History.

## Sub-features

- `quick-standard`: picking a testing standard applies its defaults and clears or raises preflight blockers.
- `quick-run`: `Run` queues the scan, and the progress band follows it to completion.
- `quick-history`: the finished scan is listed in `/history` and in `Recent Scans`.
- `quick-auth`: inline headers, a login flow, or a saved profile from the auth panel. Not yet covered by a journey; `target-scan` covers a profile.

## How to get to it (user POV)

- Choose `Findings` in the nav rail (`/`).
- Open a stored scan with `/?scan=<id>`, from History or from a target row.

## Driving it with chaos-verify

Preconditions:

- `doctor` exits 0.

- **Pick a standard.** Open the `Testing Standard` select and choose `Baseline Hygiene`. Run `chaos-verify.mjs journey quick-scan`. `URL cap` becomes `20`, and no `.standardIssue` banner shows.
- **Run.** Enter the run's target URL in the field with placeholder `https://staging.example.com` and choose `Run`. The `Scan progress` region appears, and `Download JSON` becomes enabled when the report is finished.
- **Stored state.** The newest `scan_runs` row for the target with no `target_id` is `completed`.
- **History.** Open `/history`. The target host is listed.
- **Proof.** Look at `quick-scan/form.png`, `report.png`, `history.png` and `db-scan-run.json`.

## Gotchas

- The default standard is `Client Acceptance`. It blocks `Run` until `Authorized by` and the scope hosts are filled, with the banner "Add who authorized the assessment." A journey that skips choosing a standard times out waiting for `Scan progress`.
- Choosing a standard resets `URL cap`, active checks and authorization to that standard's defaults. Set `URL cap` after choosing the standard.
- `Run` is a submit button, so pressing Enter in the URL field also starts the scan.
