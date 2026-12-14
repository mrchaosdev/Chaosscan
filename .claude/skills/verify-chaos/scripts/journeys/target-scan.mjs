import { ensureProfile, journey } from "./lib.mjs";

const NAME = "Verify target app";

await journey("target-scan", async (ctx) => {
  const { page, step, capture, expect, sql, record } = ctx;
  await ctx.signIn();
  await ensureProfile(ctx, { name: "Verify alice", password: "hunter2" });
  step("auth profile available", { name: "Verify alice" });

  await page.goto(`${ctx.base}/targets`);
  await page.getByRole("heading", { name: "Targets" }).waitFor();
  if (!(await page.locator(".registryRow", { hasText: NAME }).count())) {
    await page.getByTitle("New target").click();
    await page.getByLabel("Base URL").fill(ctx.targetUrl);
    await page.getByLabel("Name", { exact: true }).fill(NAME);
    await page.getByLabel("Customer").fill("Verify Corp");
    await page.getByLabel("Engagement").fill("Verification run");
    await page.getByLabel("Max pages").fill("10");
    await ctx.choose("Auth profile", "Verify alice");
    await capture("editor");
    await page.getByRole("button", { name: "Save target" }).click();
  }
  const row = page.locator(".registryRow", { hasText: NAME });
  await row.waitFor();
  expect((await row.innerText()).includes("auth: Verify alice"), "row shows the attached profile");
  step("target saved with its auth profile");
  await capture("target-list");

  const hitsBefore = (await ctx.targetStats()).authedHits;
  await row.getByRole("button", { name: "Scan" }).click();
  await page.waitForURL((url) => url.searchParams.has("scan"), { timeout: 15_000 });
  const scanId = new URL(page.url()).searchParams.get("scan");
  step("scan launched from the target row", { scanId });

  await page.getByTitle("Download JSON").and(page.locator(":enabled")).waitFor({ timeout: 180_000 });
  step("report finished on the scan page");
  await capture("scan-report");

  const [run] = sql(
    `select status, target_id is not null, credential_profile_id is not null, login_config_enc is not null, finding_count, pages_seen, attempt_count from scan_runs where id = '${scanId}'`
  );
  record("db-scan-run", run);
  expect(run?.[0] === "completed", `scan status ${run?.[0]}`);
  expect(run[1] === "t" && run[2] === "t", "scan row links the target and the profile");
  expect(run[3] === "t", "login config is stored encrypted on the run");
  step("database row is completed and linked", { status: run[0], findings: run[4], pages: run[5], attempts: run[6] });

  const pages = sql(`select url from scan_pages where scan_id = '${scanId}' order by url`).map(([url]) => url);
  record("db-scan-pages", pages);
  expect(pages.some((url) => url.includes("/account")), `authenticated page crawled: ${pages.join(", ")}`);
  const hitsAfter = (await ctx.targetStats()).authedHits;
  expect(hitsAfter > hitsBefore, `target app saw authenticated requests (${hitsBefore} -> ${hitsAfter})`);
  step("crawl reached /account with a session", { pages, authedHits: hitsAfter - hitsBefore });

  await page.goto(`${ctx.base}/targets`);
  const refreshed = page.locator(".registryRow", { hasText: NAME });
  await refreshed.getByText("completed").waitFor();
  step("targets list shows the last scan");
  await capture("target-list-after-scan");
});
