import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { server } from "@/test/server";
import { renderPage } from "@/test/utils";
import { ScanWizard } from "./ScanWizard";

const okPlan = (target: string) => ({
  plans: [{ target, environment: "staging", gate: { ok: true, reasons: [], notes: [], needs_confirmation: false }, steps: [{ stage: "sast", tool: "semgrep", what: "scan", cmd: "", ready: true, note: "" }], missing_tools: [], warnings: [] }],
  triage: null, model: "claude-opus-5-5", budget_usd: 5,
});

describe("ScanWizard", () => {
  it("preselects the target from the URL and walks through the steps", async () => {
    const user = userEvent.setup();
    let planBody: any;
    server.use(http.post("*/api/v1/scans/plan", async ({ request }) => { planBody = await request.json(); return HttpResponse.json(okPlan("shop")); }));
    renderPage(ScanWizard, "/scan/new", "/scan/new?target=shop");
    expect(await screen.findByRole("radio", { name: /shop/ })).toBeChecked();
    await user.click(screen.getByRole("button", { name: /Weiter/ }));
    await user.click(screen.getByLabelText(/Nur Dry-Run/));
    await user.click(screen.getByRole("button", { name: /Weiter/ }));
    expect(await screen.findByText("Freigegeben")).toBeInTheDocument();
    expect(planBody).toMatchObject({ app: "shop", profile: "passive", stages: ["sast", "dast"], triage_dry_run: true, all_targets: false });
    expect(screen.getByRole("button", { name: /Scan starten/ })).toBeEnabled();
  });

  it("does not offer broken targets", async () => {
    renderPage(ScanWizard, "/scan/new");
    expect(await screen.findByText("Gesperrt")).toBeInTheDocument();
    expect(screen.getByText(/not in scope.allow/)).toBeInTheDocument();
  });

  it("requires at least one stage", async () => {
    const user = userEvent.setup();
    renderPage(ScanWizard, "/scan/new", "/scan/new?target=shop");
    await screen.findByRole("radio", { name: /shop/ });
    await user.click(screen.getByRole("button", { name: /Weiter/ }));
    await user.click(screen.getByLabelText(/^SAST/));
    await user.click(screen.getByLabelText(/^DAST/));
    expect(screen.getByText("Mindestens eine Stufe wählen.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Weiter/ })).toBeDisabled();
  });

  it("an active scan can only be started after typing the target id", async () => {
    const user = userEvent.setup();
    let started: any;
    server.use(
      http.post("*/api/v1/scans/plan", () => HttpResponse.json(okPlan("shop"))),
      http.post("*/api/v1/scans", async ({ request }) => { started = await request.json(); return HttpResponse.json({ job_id: "J1" }); }),
    );
    renderPage(ScanWizard, "/scan/new", "/scan/new?target=shop");
    await screen.findByRole("radio", { name: /shop/ });
    await user.click(screen.getByRole("button", { name: /Weiter/ }));
    await user.selectOptions(screen.getByLabelText("Profil"), "active");
    expect(screen.getByRole("alert")).toHaveTextContent("Aktiver Scan");
    await user.click(screen.getByRole("button", { name: /Weiter/ }));
    await screen.findByText("Freigegeben");
    const start = screen.getByRole("button", { name: /Scan starten/ });
    expect(start).toBeDisabled();
    const box = screen.getByLabelText("Target-ID zur Bestätigung");
    await user.type(box, "sho");
    expect(start).toBeDisabled();
    await user.type(box, "p");
    await waitFor(() => expect(start).toBeEnabled());
    await user.click(start);
    await waitFor(() => expect(started).toMatchObject({ app: "shop", profile: "active", confirm_target_id: "shop" }));
  });

  it("shows gate rejections and keeps the start button disabled", async () => {
    const user = userEvent.setup();
    server.use(http.post("*/api/v1/scans/plan", () => HttpResponse.json({ ...okPlan("shop"), plans: [{ target: "shop", gate: { ok: false, reasons: ["authorization expired"], notes: [] }, steps: [], missing_tools: [], warnings: [] }] })));
    renderPage(ScanWizard, "/scan/new", "/scan/new?target=shop");
    await screen.findByRole("radio", { name: /shop/ });
    await user.click(screen.getByRole("button", { name: /Weiter/ }));
    await user.click(screen.getByRole("button", { name: /Weiter/ }));
    const card = await screen.findByText(/Abgelehnt – nichts wird gescannt/);
    expect(within(card.closest("div")!.parentElement!.parentElement!).getByText("authorization expired")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Scan starten/ })).toBeDisabled();
  });

  it("baseline and active profile are disabled for 'all targets'", async () => {
    const user = userEvent.setup();
    renderPage(ScanWizard, "/scan/new");
    await user.click(await screen.findByLabelText(/Alle Targets/));
    await user.click(screen.getByRole("button", { name: /Weiter/ }));
    expect(screen.getByLabelText("Profil")).toBeDisabled();
    expect(screen.getByLabelText("Baseline")).toBeDisabled();
  });
});
