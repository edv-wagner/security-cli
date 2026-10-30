import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import type { SecretsOverview } from "@/lib/types";
import { server } from "@/test/server";
import { renderPage } from "@/test/utils";
import { SecretsPage } from "./SecretsPage";

const VALUE = "Sup3r-S3cret-Value-0xDEADBEEF";

const overview = (over: Partial<SecretsOverview> = {}): SecretsOverview => ({
  vault: { exists: true, count: 1, error: null, path: "/ws/secrets.enc", key_file: "/home/u/.config/secaudit/master.key", key_exists: true, key_inside_workspace: false },
  items: [
    { name: "SHOP_PASS", source: "vault", in_vault: true, shadowed: false, updated: "2026-10-24T10:00:00+00:00", settable: true, referenced_by: ["shop"] },
    { name: "SHOP_USER", source: null, in_vault: false, shadowed: false, updated: null, settable: true, referenced_by: ["shop"] },
    { name: "AWS_SECRET_ACCESS_KEY", source: null, in_vault: false, shadowed: false, updated: null, settable: false, referenced_by: ["shop"] },
    { name: "ANTHROPIC_API_KEY", source: "env", in_vault: true, shadowed: true, updated: "2026-10-23T10:00:00+00:00", settable: true, referenced_by: ["triage"] },
  ],
  can_write: true, write_blocked: null, ...over,
});

const serve = (o: SecretsOverview) => server.use(http.get("*/api/v1/secrets", () => HttpResponse.json(o)));
const rowOf = (name: string) => screen.getByText(name, { selector: "td" }).closest("tr") as HTMLElement;

describe("SecretsPage", () => {
  it("shows where every variable comes from – and never a value", async () => {
    serve(overview());
    const { container } = renderPage(SecretsPage, "/secrets");
    await screen.findByText("SHOP_PASS");
    expect(within(rowOf("SHOP_PASS")).getByText("im Vault")).toBeInTheDocument();
    expect(within(rowOf("SHOP_USER")).getByText("nicht gesetzt")).toBeInTheDocument();
    expect(within(rowOf("ANTHROPIC_API_KEY")).getByText("aus der Server-Umgebung")).toBeInTheDocument();
    expect(within(rowOf("ANTHROPIC_API_KEY")).getByText("überschreibt Vault")).toBeInTheDocument();
    expect(within(rowOf("ANTHROPIC_API_KEY")).getByText("Triage (Claude)")).toBeInTheDocument();
    expect(container.querySelector("input")).toBeNull();      // no value field on the page itself
    expect(screen.getByText(/AES-256-GCM/)).toHaveTextContent("/ws/secrets.enc");
  });

  it("host variables are locked: no way to store them", async () => {
    serve(overview());
    renderPage(SecretsPage, "/secrets");
    await screen.findByText("AWS_SECRET_ACCESS_KEY");
    const row = within(rowOf("AWS_SECRET_ACCESS_KEY"));
    expect(row.getByText("gesperrt")).toBeInTheDocument();
    expect(row.queryByRole("button")).toBeNull();
  });

  it("sets a value with a masked field, sends exactly that and forgets it", async () => {
    const user = userEvent.setup();
    let sent: { url: string; body: unknown; csrf: string | null } | undefined;
    serve(overview());
    server.use(http.put("*/api/v1/secrets/:name", async ({ request, params }) => {
      sent = { url: String(params.name), body: await request.json(), csrf: request.headers.get("x-secaudit-csrf") };
      return HttpResponse.json({ name: params.name });
    }));
    renderPage(SecretsPage, "/secrets");
    await screen.findByText("SHOP_USER");
    await user.click(within(rowOf("SHOP_USER")).getByRole("button", { name: "Wert setzen" }));

    const dialog = await screen.findByRole("dialog");
    const input = within(dialog).getByLabelText("Wert") as HTMLInputElement;
    expect(input.type).toBe("password");
    expect(input).toHaveAttribute("autocomplete", "new-password");
    const save = within(dialog).getByRole("button", { name: /Verschlüsselt speichern/ });
    expect(save).toBeDisabled();                               // nothing typed yet
    await user.type(input, VALUE);
    await user.click(save);

    await waitFor(() => expect(sent).toBeDefined());
    expect(sent).toEqual({ url: "SHOP_USER", body: { value: VALUE }, csrf: "1" });
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(document.body.textContent).not.toContain(VALUE);    // not echoed anywhere

    await user.click(within(rowOf("SHOP_USER")).getByRole("button", { name: "Wert setzen" }));
    expect((await screen.findByLabelText("Wert") as HTMLInputElement).value).toBe("");   // and not remembered
  });

  it("offers Ersetzen for stored values and shows the server's complaint", async () => {
    const user = userEvent.setup();
    serve(overview());
    server.use(http.put("*/api/v1/secrets/:name", () => HttpResponse.json(
      { error: { code: "validation", message: "validation failed", errors: [{ loc: "value", msg: "the value must not contain control characters" }] } }, { status: 422 })));
    renderPage(SecretsPage, "/secrets");
    await screen.findByText("SHOP_PASS");
    await user.click(within(rowOf("SHOP_PASS")).getByRole("button", { name: "Ersetzen" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("Wert von SHOP_PASS ersetzen")).toBeInTheDocument();
    await user.type(within(dialog).getByLabelText("Wert"), "x");
    await user.click(within(dialog).getByRole("button", { name: /Verschlüsselt speichern/ }));
    expect(await within(dialog).findByText("the value must not contain control characters")).toBeInTheDocument();
    expect(screen.getByRole("dialog")).toBeInTheDocument();    // stays open so nothing typed is lost
  });

  it("a new variable needs a valid name", async () => {
    const user = userEvent.setup();
    serve(overview());
    renderPage(SecretsPage, "/secrets");
    await user.click(await screen.findByRole("button", { name: /Variable hinzufügen/ }));
    const dialog = await screen.findByRole("dialog");
    const name = within(dialog).getByLabelText("Name der Variablen");
    await user.type(name, "my-var");
    expect(within(dialog).getByText("Ungültiger Name")).toBeInTheDocument();
    await user.clear(name);
    await user.type(name, "my_var");                           // upper-cased as you type
    expect(name).toHaveValue("MY_VAR");
    await user.type(within(dialog).getByLabelText("Wert"), "x");
    expect(within(dialog).getByRole("button", { name: /Verschlüsselt speichern/ })).toBeEnabled();
  });

  it("removes a stored value only after confirmation", async () => {
    const user = userEvent.setup();
    let deleted: string | undefined;
    serve(overview());
    server.use(http.delete("*/api/v1/secrets/:name", ({ params }) => { deleted = String(params.name); return HttpResponse.json({ name: params.name }); }));
    renderPage(SecretsPage, "/secrets");
    await screen.findByText("SHOP_PASS");
    await user.click(within(rowOf("SHOP_PASS")).getByRole("button", { name: /SHOP_PASS aus dem Vault entfernen/ }));
    expect(deleted).toBeUndefined();
    await user.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Löschen" }));
    await waitFor(() => expect(deleted).toBe("SHOP_PASS"));
    expect(within(rowOf("SHOP_USER")).queryByRole("button", { name: /entfernen/ })).toBeNull();   // nothing stored, nothing to remove
  });

  it.each([
    ["read_only", /schreibgeschützt/],
    ["local_only", /nur von dem Rechner/],
  ] as const)("when writing is blocked (%s) it says why and offers no write button", async (why, text) => {
    serve(overview({ can_write: false, write_blocked: why }));
    renderPage(SecretsPage, "/secrets");
    await screen.findByText("SHOP_PASS");
    expect(screen.getByRole("note")).toHaveTextContent(text);
    expect(screen.getByRole("button", { name: /Variable hinzufügen/ })).toBeDisabled();
    expect(within(rowOf("SHOP_USER")).getByRole("button", { name: "Wert setzen" })).toBeDisabled();
    expect(within(rowOf("SHOP_PASS")).getByRole("button", { name: /entfernen/ })).toBeDisabled();
  });

  it("explains a broken vault instead of showing an empty list silently", async () => {
    const o = overview();
    o.vault.error = "the master key /home/u/.config/secaudit/master.key is missing";
    serve(o);
    renderPage(SecretsPage, "/secrets");
    expect(await screen.findByRole("alert")).toHaveTextContent("master.key is missing");
  });

  it("warns when the key sits next to the data", async () => {
    const o = overview();
    o.vault.key_inside_workspace = true;
    serve(o);
    renderPage(SecretsPage, "/secrets");
    expect(await screen.findByText(/direkt neben den Daten/)).toBeInTheDocument();
  });
});
