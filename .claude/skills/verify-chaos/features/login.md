# Sign in

Every page and every `/api/*` proxy route needs the admin session. A visitor who is not signed in goes to `/login`, a wrong password stays on that page with an error, and the right password returns the visitor to the page they asked for.

## Sub-features

- `login-redirect`: a protected page sends a signed-out visitor to `/login?from=<path>`.
- `login-refuse`: a wrong password shows an error and no session is issued.
- `login-accept`: the admin password opens the requested page.

## How to get to it (user POV)

- Open any page, such as `/targets`, without a session.
- Open `/login` directly.
- Choose `Sign out` in the nav rail, then open any page.

## Driving it with chaos-verify

Preconditions:

- `doctor` exits 0.

- **Redirect.** Open `/targets` without a session. Run `chaos-verify.mjs journey login`. The URL becomes `/login?from=%2Ftargets`.
- **Refuse.** Enter `admin` and a wrong password, then choose `Sign in`. `.loginError` reads `Invalid credentials` and the path stays `/login`.
- **Accept.** Enter the run's admin password. The browser lands on `/targets` and the `Targets` heading renders.
- **Proof.** Look at `login/wrong-password.png` and `login/signed-in.png`, and at `steps.json` with `"ok": true`.

## Gotchas

- `getByRole("alert")` matches Next's empty route announcer. Use `.loginError` for the error text.
- Login is rate limited (in memory when `REDIS_URL` is empty). Many wrong passwords in a row lock the admin out until the process restarts.
- The admin password is random for each run. Read it from `env`. Never use the `.env` value.
