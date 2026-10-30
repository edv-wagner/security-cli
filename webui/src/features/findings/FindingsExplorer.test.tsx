import { fireEvent, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { findings, info, server } from "@/test/server";
import { renderPage } from "@/test/utils";
import { FindingsExplorer } from "./FindingsExplorer";

const Page = () => <FindingsExplorer run="R2" app="shop" />;

describe("FindingsExplorer", () => {
  it("lists findings with severity, status flags and facet counts", async () => {
    server.use(http.get("*/api/v1/runs/R2/findings", () => HttpResponse.json(findings)));
    renderPage(Page, "/");
    expect(await screen.findByText("SQL injection")).toBeInTheDocument();
    expect(screen.getAllByText("neu")).toHaveLength(1);
    expect(screen.getByText("1–2 von 2")).toBeInTheDocument();
    expect(screen.getByLabelText(/Hoch/)).not.toBeChecked();
  });

  it("sends the chosen filters to the API and resets them", async () => {
    const user = userEvent.setup();
    const seen: URL[] = [];
    server.use(http.get("*/api/v1/runs/R2/findings", ({ request }) => { seen.push(new URL(request.url)); return HttpResponse.json(findings); }));
    renderPage(Page, "/");
    await screen.findByText("SQL injection");
    expect(seen.at(-1)!.searchParams.getAll("status")).toEqual(["open"]);
    await user.click(screen.getByLabelText(/Hoch/));
    await waitFor(() => expect(seen.at(-1)!.searchParams.getAll("severity")).toEqual(["high"]));
    await user.click(screen.getByLabelText("Nur neue Findings"));
    await waitFor(() => expect(seen.at(-1)!.searchParams.get("only_new")).toBe("true"));
    await user.type(screen.getByLabelText(/Suchen/), "sql");
    await waitFor(() => expect(seen.at(-1)!.searchParams.get("q")).toBe("sql"));
    await user.click(screen.getByRole("button", { name: /Zurücksetzen/ }));
    await waitFor(() => expect(seen.at(-1)!.searchParams.get("q")).toBeNull());
    expect(seen.at(-1)!.searchParams.getAll("severity")).toEqual([]);
  });

  it("explains an empty result differently with and without filters", async () => {
    const user = userEvent.setup();
    server.use(http.get("*/api/v1/runs/R2/findings", ({ request }) => {
      const sev = new URL(request.url).searchParams.get("severity");
      return HttpResponse.json(sev ? { ...findings, total: 0, items: [] } : findings);
    }));
    renderPage(Page, "/");
    await screen.findByText("SQL injection");
    await user.click(screen.getByLabelText(/Niedrig/));
    expect(await screen.findByText("Keine Findings für diese Filter")).toBeInTheDocument();
  });

  it("opens the detail drawer for a row (keyboard accessible)", async () => {
    server.use(
      http.get("*/api/v1/runs/R2/findings", () => HttpResponse.json(findings)),
      http.get("*/api/v1/findings/:fp", () => HttpResponse.json({
        run_id: "R2", app_id: "shop", is_new: true, history: { first_seen: null, last_seen: null, first_run: "R1", runs: [{ run_id: "R2", started: "2026-01-01T00:00:00Z", run_status: "completed", severity: "high", status: "open" }] },
        finding: { fingerprint: "v1:a", title: "SQL injection", description: "bad", category: "sast", severity: "high", severity_original: "high", confidence: null, status: "open", sources: [{ tool: "semgrep", rule_id: "r1" }], cwe: ["CWE-89"], owasp: [], vuln_ids: [], cvss: null, location: { kind: "code", path: "a.php", start_line: 3, snippet: "$x" }, additional_locations: [], occurrences: 1, evidence: null, remediation: null, references: [], tags: [], suppression: null, first_seen: null, last_seen: null, triage: null, override: null },
      })),
      http.get("*/api/v1/system/info", () => HttpResponse.json(info)),
    );
    renderPage(Page, "/");
    const row = await screen.findByRole("row", { name: "SQL injection" });
    expect(row).toHaveAttribute("tabindex", "0");           // reachable with Tab; real key handling is covered by the Playwright suite
    fireEvent.keyDown(row, { key: "Enter" });
    expect(await screen.findByText("Noch nicht triagiert.")).toBeInTheDocument();
    expect(screen.getByText("CWE-89")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Akzeptieren/ })).toBeEnabled();
  });
});
