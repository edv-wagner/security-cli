import { screen, waitFor } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { portfolio, server } from "@/test/server";
import { renderPage } from "@/test/utils";
import { Dashboard } from "./Dashboard";

describe("Dashboard", () => {
  it("shows an app card with counts, new findings and coverage gaps", async () => {
    renderPage(Dashboard, "/");
    expect(await screen.findByText("1 neu")).toBeInTheDocument();
    expect(screen.getByText("Lücke: zap")).toBeInTheDocument();
    expect(screen.getByText("3 offen")).toBeInTheDocument();
    expect(screen.getByText("1 / 2")).toBeInTheDocument();      // critical / high
  });

  it("points out blocked targets under 'needs attention'", async () => {
    renderPage(Dashboard, "/");
    expect(await screen.findByText("Target old wird von den Gates abgelehnt")).toBeInTheDocument();
  });

  it("has a call to action when there are no runs yet", async () => {
    server.use(http.get("*/api/v1/portfolio", () => HttpResponse.json([])));
    renderPage(Dashboard, "/");
    expect(await screen.findByText("Noch keine Ergebnisse")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Ersten Scan starten/ })).toBeInTheDocument();
  });

  it("shows the API error instead of an empty page", async () => {
    server.use(http.get("*/api/v1/portfolio", () => HttpResponse.json({ error: { code: "x", message: "database is locked" } }, { status: 500 })));
    renderPage(Dashboard, "/");
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("database is locked"));
    expect(portfolio.length).toBe(1);
  });
});
