# Auth profiles

An analyst saves credentials once as a named profile: auth headers, a login form, and an optional second account. The analyst can check that the profile still signs in, and can attach it to a target or pick it on the scan form. Secrets are encrypted at rest and the UI and API never return them.

## Sub-features

- `profile-create`: save a profile with a login flow from the editor.
- `profile-check-ok`: `Check` signs in against a URL and shows `Signed in as <user>` with the landing URL.
- `profile-check-fail`: a wrong password shows a red failure notice and stores `last_validation_ok = false`.
- `profile-secrets`: the password is stored only as ciphertext and is absent from `GET /api/credential-profiles`.
- `profile-edit` and `profile-delete`: edit metadata, replace secrets, delete. These are not yet covered by a journey.

## How to get to it (user POV)

- Choose `Auth Profiles` in the nav rail (`/profiles`), then the `New auth profile` button.
- On the Findings page, open the auth panel and use the profile picker.
- On `/targets`, use the `Auth profile` select in the target editor.

## Driving it with chaos-verify

Preconditions:

- `doctor` exits 0. The run's random `RULESCAN_CREDENTIAL_KEY` enables the `New auth profile` button.

- **Create.** Choose `New auth profile` and fill `Name` = `Verify alice`. Tick `Sign in with a login form`, then fill `Login URL` = `/login`, `Username` = `alice`, `Password` = `hunter2`, and `Success URL` = `/account`. Choose `Save profile`. Run `chaos-verify.mjs journey auth-profile`. A row named `Verify alice` appears.
- **Check, valid.** In that row choose `Check`, enter the run's target URL and choose `Sign in now`. A `.formNotice.ok` reads `Signed in as alice - landed on …/account`.
- **Check, wrong password.** Do the same with a profile whose password is `wrong`. A `.formNotice.danger` reports the login failure.
- **Stored state.** Run `chaos-verify.mjs sql "select name, last_validation_ok, secrets_enc like '%hunter2%' from credential_profiles"`. You get `t` for alice, `f` for the wrong password, and `f` for plaintext in every row.
- **Proof.** Look at `auth-profile/check-ok.png`, `check-failed.png`, `db-credential-profiles.json` and `api-credential-profiles.json` (no `hunter2`).

## Gotchas

- Without `RULESCAN_CREDENTIAL_KEY` the create button is disabled, with a tooltip. That is expected, not a failure.
- A profile bound to one job (`Restrict to job`) is hidden from the pickers of other jobs.
- Editing a profile keeps the existing secrets unless you replace them. Replacing them clears the last check result.
