import { ensureProfile, journey } from "./lib.mjs";

async function check(ctx, name) {
  const { page } = ctx;
  const row = page.locator(".registryRow", { hasText: name });
  await row.getByRole("button", { name: "Check" }).click();
  await page.getByPlaceholder("https://app.example.com - the site these credentials belong to").fill(ctx.targetUrl);
  await page.getByRole("button", { name: "Sign in now" }).click();
  const notice = page.locator(".formNotice.ok, .formNotice.danger").first();
  await notice.waitFor({ timeout: 30_000 });
  return { ok: await notice.evaluate((el) => el.classList.contains("ok")), message: await notice.innerText() };
}

await journey("auth-profile", async (ctx) => {
  const { page, step, capture, expect, sql, record } = ctx;
  await ctx.signIn();

  await ensureProfile(ctx, { name: "Verify alice", password: "hunter2" });
  step("profile saved from the editor", { name: "Verify alice" });

  const good = await check(ctx, "Verify alice");
  expect(good.ok, `valid login should pass the check: ${good.message}`);
  step("check signs in with the saved login", good);
  await capture("check-ok");

  await ensureProfile(ctx, { name: "Verify wrong password", password: "wrong" });
  const bad = await check(ctx, "Verify wrong password");
  expect(!bad.ok, `wrong password should fail the check: ${bad.message}`);
  step("check reports a wrong password", bad);
  await capture("check-failed");

  await page.reload();
  await page.locator(".registryRow", { hasText: "Verify alice" }).waitFor();
  await capture("list-after-reload");

  const rows = sql(
    "select name, last_validation_ok, secrets_enc like '%hunter2%' as plaintext_password, header_names::text, login_username from credential_profiles order by name"
  );
  record("db-credential-profiles", rows);
  const alice = rows.find(([name]) => name === "Verify alice");
  const wrong = rows.find(([name]) => name === "Verify wrong password");
  expect(alice?.[1] === "t" && wrong?.[1] === "f", `stored validation results: ${JSON.stringify(rows)}`);
  expect(rows.every((row) => row[2] === "f"), "secrets must be stored encrypted");
  step("database stores both results and no plaintext password", { rows });

  const api = await page.evaluate(async () => (await fetch("/api/credential-profiles")).text());
  record("api-credential-profiles", JSON.parse(api));
  expect(!api.includes("hunter2"), "API must never return a password");
  step("profile API never returns the password");
});
