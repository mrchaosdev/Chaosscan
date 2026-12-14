import { journey, state } from "./lib.mjs";

await journey("login", async ({ page, base, step, capture, expect }) => {
  await page.goto(`${base}/targets`);
  await page.waitForURL((url) => url.pathname === "/login");
  step("protected page redirects to /login", { url: page.url() });

  await page.getByLabel("Username").fill("admin");
  await page.getByLabel("Password").fill("not-the-password");
  await page.getByRole("button", { name: "Sign in" }).click();
  const alert = page.locator(".loginError");
  await alert.waitFor();
  const message = await alert.innerText();
  expect(/invalid/i.test(message), `login error shown: "${message}"`);
  expect(new URL(page.url()).pathname === "/login", "still on /login after a wrong password");
  step("wrong password is refused", { message });
  await capture("wrong-password");

  await page.getByLabel("Password").fill(state.secrets.adminPassword);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.waitForURL((url) => !url.pathname.startsWith("/login"));
  step("admin signs in", { url: page.url() });

  await page.goto(`${base}/targets`);
  await page.getByRole("heading", { name: "Targets" }).waitFor();
  expect(new URL(page.url()).pathname === "/targets", "session cookie opens /targets");
  step("session opens a protected page");
  await capture("signed-in");
});
