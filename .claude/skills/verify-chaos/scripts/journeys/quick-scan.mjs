import { journey } from "./lib.mjs";

await journey("quick-scan", async (ctx) => {
  const { page, step, capture, expect, sql, record } = ctx;
  await ctx.signIn();
  await page.goto(`${ctx.base}/`);

  await ctx.choose("Testing Standard", /Baseline Hygiene/);
  await page.getByPlaceholder("https://staging.example.com").fill(ctx.targetUrl);
  expect((await page.locator(".standardIssue").count()) === 0, "Baseline Hygiene has no preflight blocker");
  step("Baseline Hygiene standard selected, preflight clear", { urlCap: await page.getByLabel("URL cap").inputValue() });
  await capture("form");
  await page.getByRole("button", { name: "Run", exact: true }).click();
  step("scan submitted from the Findings form", { target: ctx.targetUrl });

  await page.getByRole("region", { name: "Scan progress" }).waitFor();
  step("progress band appears");
  await page.getByTitle("Download JSON").and(page.locator(":enabled")).waitFor({ timeout: 180_000 });
  step("report finished");
  await capture("report");

  const [run] = sql(
    `select id, status, finding_count, pages_seen, target_id is null from scan_runs where target_url like '${ctx.targetUrl}%' and target_id is null order by created_at desc limit 1`
  );
  record("db-scan-run", run);
  expect(run?.[1] === "completed", `latest unsaved-target scan status ${run?.[1]}`);
  step("database row is completed", { scanId: run[0], findings: run[2], pages: run[3] });

  await page.goto(`${ctx.base}/history`);
  await page.getByText(ctx.targetUrl.replace(/^https?:\/\//, "")).first().waitFor();
  step("scan listed in History");
  await capture("history");
});
