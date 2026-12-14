# Targets

A target is a saved site inside a job, with its engine, page budget, scope and optional auth profile. The analyst rescans it with one click, and the list shows the last scan's status and findings.

## Sub-features

- `target-create`: save a target and create its job from `Customer` and `Engagement`.
- `target-auth`: attach an auth profile, so the scan signs in before it crawls.
- `target-scan`: `Scan` queues a scan with the saved settings and opens `/?scan=<id>`.
- `target-last-scan`: the row shows the last scan's status and finding counts.
- `target-authorize`: active checks, or a ZAP, Nmap or Nikto engine, require ticking the authorization box at each launch. Not yet covered by a journey.

## How to get to it (user POV)

- Choose `Targets` in the nav rail (`/targets`), then the `New target` button.
- On a job's page (`/customers/<id>`), choose `Targets` to see that job's targets.

## Driving it with chaos-verify

Preconditions:

- `doctor` exits 0. The journey creates the `Verify alice` profile if it is missing.

- **Create.** Choose `New target` and fill `Base URL` = the run's target URL, `Name` = `Verify target app`, `Customer` = `Verify Corp`, `Engagement` = `Verification run` and `Max pages` = `10`. Set `Auth profile` to `Verify alice`. Choose `Save target`. Run `chaos-verify.mjs journey target-scan`. The row shows the chips `Chaos`, `10 pages` and `auth: Verify alice`.
- **Scan.** Choose `Scan` in the row. The URL becomes `/?scan=<id>`, and `Download JSON` becomes enabled when the report is finished (within about 60 s).
- **Stored state.** The `scan_runs` row is `completed`, with `target_id`, `credential_profile_id` and `login_config_enc` set. `scan_pages` includes `/account` and `/account/orders`, and the target app's `authedHits` went up.
- **Last scan.** Open `/targets` again. The row shows `COMPLETED` with the finding count.
- **Proof.** Look at `target-scan/target-list.png`, `scan-report.png`, `target-list-after-scan.png`, `db-scan-run.json` and `db-scan-pages.json`.

## Gotchas

- The same base URL twice in one job is refused (case-insensitive). The journey reuses the existing row instead.
- A passive `rulescan` scan launches with no confirmation form. Active checks or another engine open `Confirm authorization for …` first.
- Only the Chaos engine accepts an auth profile. Choosing another engine disables the `Auth profile` select.
