import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

test("dashboard shows the app, the new finding and what needs attention", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
  await expect(page.getByText("1 neu")).toBeVisible();
  await expect(page.getByText("Autorisierung von shop läuft in")).toBeVisible();
});

test("language and theme switches persist across reloads", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("button", { name: "Sprache wechseln" }).click();
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
  await expect(page.getByRole("link", { name: "New scan" }).first()).toBeVisible();
  await page.reload();
  await expect(page.getByRole("link", { name: "New scan" }).first()).toBeVisible();
  await page.getByRole("button", { name: /Color scheme/ }).click();           // system → light
  await page.getByRole("button", { name: /Color scheme/ }).click();           // light → dark
  await expect(page.locator("html")).toHaveClass(/dark/);
  await page.reload();
  await expect(page.locator("html")).toHaveClass(/dark/);
  await page.evaluate(() => localStorage.clear());
});

test("findings: filter, search and open a finding with the keyboard", async ({ page }) => {
  await page.goto("/findings?app=shop");
  await expect(page.getByText("1–9 von 9")).toBeVisible();
  await page.getByLabel(/^Hoch/).check();
  await expect(page.getByText("1–3 von 3")).toBeVisible();
  await page.getByLabel(/Suchen/).fill("unserialize");
  await expect(page.getByText("1–1 von 1")).toBeVisible();
  const row = page.getByRole("row", { name: /unserialize/ });
  await row.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("dialog")).toContainText("unserialize() auf Eingabedaten");
  await expect(page.getByRole("dialog")).toContainText("Noch nicht triagiert.");
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
});

test("a finding can be accepted (suppression) and overridden, then both are listed and removable", async ({ page }) => {
  await page.goto("/findings?app=shop");
  await page.getByRole("row", { name: /CSRF-Schutz deaktiviert/ }).click();
  await page.getByRole("button", { name: "Akzeptieren" }).click();
  await page.getByLabel("Begründung").fill("Interner Dienst, Risiko akzeptiert");
  await page.getByRole("dialog").filter({ hasText: "Finding akzeptieren" }).getByRole("button", { name: "Akzeptieren" }).click();
  await expect(page.getByText("Als Unterdrückung gespeichert")).toBeVisible();

  await page.getByRole("button", { name: "Übersteuern" }).click();
  await page.getByLabel("Severity").selectOption("info");
  await page.getByLabel("Begründung").fill("Kein Produktivsystem");
  await page.getByRole("dialog").filter({ hasText: "Bewertung übersteuern" }).getByRole("button", { name: "Speichern" }).click();
  await expect(page.getByText("Override gespeichert")).toBeVisible();
  await page.keyboard.press("Escape");

  await page.goto("/suppressions");
  await page.getByRole("tab", { name: /shop/ }).click();
  await expect(page.getByText("Interner Dienst, Risiko akzeptiert")).toBeVisible();
  await expect(page.getByText("Kein Produktivsystem")).toBeVisible();
  await page.getByRole("button", { name: "Entfernen" }).click();
  await expect(page.getByText("Kein Produktivsystem")).toHaveCount(0);
});

test("scan lifecycle: wizard → plan → live job → result → run", async ({ page }) => {
  await page.goto("/scan/new?target=shop");
  await expect(page.getByRole("radio", { name: /shop/ })).toBeChecked();
  await page.getByRole("button", { name: "Weiter" }).click();
  await page.getByRole("button", { name: "Weiter" }).click();
  await expect(page.getByText("Freigegeben")).toBeVisible();
  await page.getByRole("button", { name: "Scan starten" }).click();
  await expect(page).toHaveURL(/\/jobs\//);
  await expect(page.getByText("Läuft").first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Abbrechen" }).first()).toBeVisible();
  await expect(page.getByRole("log")).toContainText("stage 1: SAST");
  await expect(page.getByText("Run öffnen")).toBeVisible({ timeout: 30_000 });
  await expect(page.getByText(/Fertig|Gate verletzt/).first()).toBeVisible();   // the demo data has high findings → gate
  await page.getByRole("link", { name: "Run öffnen" }).click();
  await expect(page.getByRole("tab", { name: /Findings/ })).toBeVisible();
  await page.getByRole("tab", { name: "Abdeckung" }).click();
  await expect(page.getByRole("cell", { name: "semgrep" }).first()).toBeVisible();
  await page.getByRole("tab", { name: "Report" }).click();
  await expect(page.frameLocator("iframe").locator("body")).toContainText("Security-Report");
});

test("a running scan can be cancelled and ends as aborted", async ({ page }) => {
  await page.goto("/scan/new?target=shop");
  await page.getByRole("button", { name: "Weiter" }).click();
  await page.getByRole("button", { name: "Weiter" }).click();
  await page.getByRole("button", { name: "Scan starten" }).click();
  await expect(page).toHaveURL(/\/jobs\//);
  await expect(page.getByText("semgrep").first()).toBeVisible();   // a run exists once the first scanner shows up
  await page.getByRole("button", { name: "Abbrechen" }).first().click();
  await page.getByRole("dialog").getByRole("button", { name: "Abbrechen" }).click();
  await expect(page.getByText("Abgebrochen").first()).toBeVisible({ timeout: 20_000 });
  await page.goto("/runs");
  await expect(page.getByText("Unterbrochen").first()).toBeVisible();
});

test("leaving a running job and coming back keeps the pipeline and scanner cards", async ({ page }) => {
  await page.goto("/scan/new?target=blog");
  await page.getByRole("button", { name: "Weiter" }).click();
  await page.getByRole("button", { name: "Weiter" }).click();
  await page.getByRole("button", { name: "Scan starten" }).click();
  await expect(page).toHaveURL(/\/jobs\//);
  const jobUrl = page.url();
  await expect(page.getByText("semgrep").first()).toBeVisible();
  await page.goto("/runs");                                    // job keeps running in the background
  await page.goto(jobUrl);
  await expect(page.getByText("semgrep").first()).toBeVisible();
  await expect(page.getByText("Fertig", { exact: true }).or(page.getByText("Läuft", { exact: true })).first()).toBeVisible();
});

test("configuration: a scope change needs an explicit confirmation and shows the diff", async ({ page }) => {
  await page.goto("/settings");
  await page.getByRole("tab", { name: "Scope" }).click();
  await page.getByRole("button", { name: "Eintrag hinzufügen" }).first().click();
  await page.getByLabel("Wert").last().fill("*.corp.example.com");
  await expect(page.getByText(/Der Scope wird geändert/)).toBeVisible();
  await page.getByRole("button", { name: "Speichern" }).click();
  const dlg = page.getByRole("dialog");
  await expect(dlg).toContainText("Scope-Änderung bestätigen");
  await expect(dlg).toContainText("*.corp.example.com");
  await dlg.getByRole("button", { name: "Abbrechen" }).click();

  // the scope tester uses the unsaved scope
  await page.getByLabel("Adresse").fill("https://app.corp.example.com/login");
  await page.getByRole("button", { name: "Prüfen" }).click();
  await expect(page.getByRole("status")).toContainText("Erlaubt");
  await page.getByLabel("Adresse").fill("https://evil.example.org/");
  await page.getByRole("button", { name: "Prüfen" }).click();
  await expect(page.getByRole("status")).toContainText("Abgelehnt");

  await page.getByRole("button", { name: "Speichern" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Speichern" }).click();
  await expect(page.getByText("Konfiguration gespeichert")).toBeVisible();
  await page.waitForTimeout(1200);                       // the page reloads itself after saving
  await page.goto("/settings");
  await page.getByRole("tab", { name: "YAML" }).click();
  await expect(page.locator(".cm-content")).toContainText("*.corp.example.com");
  await expect(page.locator(".cm-content")).toContainText("# secaudit demo configuration");   // comments survive
});

test("targets: edit with the form, comments stay, an invalid value is reported", async ({ page }) => {
  await page.goto("/targets/shop");
  await page.getByLabel("Name", { exact: true }).fill("Shop (Staging)");
  await expect(page.getByText("gültig", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Speichern" }).click();
  await expect(page.getByText("Target gespeichert")).toBeVisible();
  await page.getByRole("tab", { name: "YAML" }).click();
  await expect(page.locator(".cm-content")).toContainText("name: Shop (Staging)");
  await expect(page.locator(".cm-content")).toContainText("# Shop (Symfony + Vue) (demo)");
  await page.getByRole("tab", { name: "Formular" }).click();
  await page.getByLabel("Base URL").fill("https://evil.example.org");
  await expect(page.getByText(/is not in scope\.allow/)).toBeVisible();
});

test("a plaintext password cannot be typed into a credential field", async ({ page }) => {
  await page.goto("/targets/shop");
  await page.getByRole("tab", { name: "YAML" }).click();
  await page.locator(".cm-content").click();
  await page.keyboard.press("Control+A");
  // insertText: no key events, so the editor does not auto-indent the YAML
  await page.keyboard.insertText("id: shop\nname: Shop\nenvironment: local\nauthorization:\n  statement: mine\n  valid_until: 2099-01-01\nweb:\n  base_url: http://localhost:8088\n  auth:\n    type: bearer_static\n    token: abcdefghijklmnop123\n");
  await expect(page.getByText(/plaintext credential/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Speichern" })).toBeDisabled();
});

const SECRET = "E2e-S3cret-Value-0xDEADBEEF";

test("credentials: a value goes in, is shown as stored, and never comes back", async ({ page }) => {
  await page.goto("/secrets");
  await expect(page.getByRole("heading", { name: "Zugangsdaten" })).toBeVisible();
  await page.getByRole("button", { name: "Variable hinzufügen" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Name der Variablen").fill("e2e_demo_pass");
  await expect(dialog.getByLabel("Name der Variablen")).toHaveValue("E2E_DEMO_PASS");
  const value = dialog.getByLabel("Wert", { exact: true });
  await expect(value).toHaveAttribute("type", "password");
  await value.fill(SECRET);
  await dialog.getByRole("button", { name: /Verschlüsselt speichern/ }).click();
  await expect(page.getByText("E2E_DEMO_PASS gespeichert")).toBeVisible();

  const row = page.getByRole("row", { name: /E2E_DEMO_PASS/ });
  await expect(row.getByText("im Vault")).toBeVisible();
  expect(await page.content()).not.toContain(SECRET);
  await page.reload();
  await expect(row.getByText("im Vault")).toBeVisible();
  expect(await page.content()).not.toContain(SECRET);
  // the server cannot hand it back either
  const list = await page.request.get("/api/v1/secrets");
  expect(await list.text()).not.toContain(SECRET);

  await row.getByRole("button", { name: /aus dem Vault entfernen/ }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Löschen" }).click();
  await expect(page.getByText("E2E_DEMO_PASS aus dem Vault entfernt")).toBeVisible();
  await expect(page.getByRole("row", { name: /E2E_DEMO_PASS/ })).toHaveCount(0);
});

test("credentials: the target editor sets the value behind a ${VAR} and the check turns green", async ({ page }) => {
  await page.goto("/targets/shop");
  await page.getByRole("tab", { name: "YAML" }).click();
  await page.locator(".cm-content").click();
  await page.keyboard.press("Control+A");
  await page.keyboard.insertText("id: shop\nname: Shop\nenvironment: local\nauthorization:\n  statement: mine\n  valid_until: 2099-01-01\nweb:\n  base_url: http://localhost:8088\n  auth:\n    type: bearer_static\n    token: ${E2E_EDITOR_TOKEN}\n");
  await expect(page.getByText("nicht gesetzt").first()).toBeVisible();
  await page.getByRole("tab", { name: "Formular" }).click();
  await page.getByRole("button", { name: "Wert setzen" }).first().click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByText("Wert für E2E_EDITOR_TOKEN setzen")).toBeVisible();
  await dialog.getByLabel("Wert", { exact: true }).fill(SECRET);
  await dialog.getByRole("button", { name: /Verschlüsselt speichern/ }).click();
  await expect(page.getByText("gesetzt (Vault)").first()).toBeVisible();
  expect(await page.content()).not.toContain(SECRET);
  // tidy up: the throw-away server keeps it otherwise
  const del = await page.request.delete("/api/v1/secrets/E2E_EDITOR_TOKEN", { headers: { "x-secaudit-csrf": "1" } });
  expect(del.status()).toBe(200);
});

test("credentials: read-only server shows the values' state but cannot change them", async ({ page }) => {
  await page.goto("http://localhost:8798/secrets");
  await expect(page.getByRole("note").filter({ hasText: "schreibgeschützt" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Variable hinzufügen" })).toBeDisabled();
  const put = await page.request.put("http://localhost:8798/api/v1/secrets/E2E_NOPE", { data: { value: "x" }, headers: { "x-secaudit-csrf": "1" } });
  expect(put.status()).toBe(403);
  expect((await put.json()).error.code).toBe("read_only");
});

test("system: doctor lists the tools, updates and the change log work", async ({ page }) => {
  await page.goto("/system");
  await expect(page.getByRole("cell", { name: /^semgrep/ }).first()).toBeVisible();
  await page.getByRole("tab", { name: "Änderungsprotokoll" }).click();
  await expect(page.getByText("write:global").first()).toBeVisible();
  await page.getByRole("tab", { name: "Wartung" }).click();
  await page.getByRole("button", { name: /Vorschau/ }).click();
  await expect(page.getByText(/Runs, .* Rohverzeichnisse/)).toBeVisible();
});

test("API refuses cross-site style requests", async ({ request }) => {
  const noHeader = await request.post("/api/v1/scans/plan", { data: { app: "shop" } });
  expect(noHeader.status()).toBe(403);
  expect((await noHeader.json()).error.code).toBe("csrf");
  const evilOrigin = await request.post("/api/v1/scans/plan", { data: { app: "shop" }, headers: { "x-secaudit-csrf": "1", origin: "https://evil.example.org" } });
  expect(evilOrigin.status()).toBe(403);
  const badHost = await request.get("/api/v1/health", { headers: { host: "evil.example.org" } });
  expect(badHost.status()).toBe(403);
  const traversal = await request.get("/api/v1/runs/latest/artifacts/..%2F..%2Fsecret.key?app=shop");
  expect(traversal.status()).toBe(404);
});

test("read-only server: edits are disabled, scans still work", async ({ page }) => {
  await page.goto("http://localhost:8798/targets/shop");
  await expect(page.getByText("Schreibgeschützt").first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Speichern" })).toBeDisabled();
  await expect(page.getByRole("button", { name: "Löschen" })).toBeDisabled();
  await page.goto("http://localhost:8798/suppressions");
  await expect(page.getByRole("button", { name: "Unterdrückung hinzufügen" })).toBeDisabled();
  await page.goto("http://localhost:8798/scan/new?target=shop");
  await page.getByRole("button", { name: "Weiter" }).click();
  await page.getByRole("button", { name: "Weiter" }).click();
  await expect(page.getByRole("button", { name: "Scan starten" })).toBeEnabled();
});

for (const [name, path] of [["dashboard", "/"], ["findings", "/findings?app=shop"], ["runs", "/runs"], ["targets", "/targets"], ["target editor", "/targets/shop"],
  ["config", "/settings"], ["suppressions", "/suppressions"], ["credentials", "/secrets"], ["system", "/system"], ["scan wizard", "/scan/new?target=shop"]]) {
  test(`accessibility (axe): ${name} has no serious or critical violations`, async ({ page }) => {
    await page.goto(path);
    await page.waitForLoadState("networkidle");
    await page.waitForTimeout(500);
    const res = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze();
    const bad = res.violations.filter((v) => v.impact === "serious" || v.impact === "critical");
    expect(bad.map((v) => `${v.id}: ${v.nodes.slice(0, 3).map((n) => n.target.join(" ")).join(" | ")}`)).toEqual([]);
  });
}
