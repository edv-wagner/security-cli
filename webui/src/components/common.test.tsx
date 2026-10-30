import { render, screen } from "@testing-library/react";
import { ApiError } from "@/lib/api";
import { ErrorView, SeverityBadge, SeverityBar, StatusBadge, UnifiedDiff } from "./common";

describe("common components", () => {
  it("shows severity as text, never by color alone", () => {
    render(<SeverityBadge severity="critical" />);
    expect(screen.getByText("Kritisch")).toBeInTheDocument();
  });

  it("falls back to info for unknown severities", () => {
    render(<SeverityBadge severity="weird" />);
    expect(screen.getByText("Info")).toBeInTheDocument();
  });

  it("describes the severity bar for screen readers", () => {
    render(<SeverityBar counts={{ high: 2, low: 1 }} />);
    expect(screen.getByRole("img")).toHaveAttribute("aria-label", expect.stringContaining("high: 2"));
  });

  it("distinguishes a finished job from one that violated the gate", () => {
    const { rerender } = render(<StatusBadge status="succeeded" exitCode={0} />);
    expect(screen.getByText("Fertig")).toBeInTheDocument();
    rerender(<StatusBadge status="succeeded" exitCode={1} />);
    expect(screen.getByText("Gate verletzt")).toBeInTheDocument();
    rerender(<StatusBadge status="waiting_confirmation" />);
    expect(screen.getByText("Wartet auf Bestätigung")).toBeInTheDocument();
  });

  it("lists field errors and gate reasons of an API error", () => {
    render(<ErrorView error={new ApiError(422, "validation", "invalid", [{ loc: "scope.allow", msg: "must not be empty" }], ["reason one"])} />);
    expect(screen.getByRole("alert")).toHaveTextContent("scope.allow");
    expect(screen.getByText("reason one")).toBeInTheDocument();
  });

  it("renders a unified diff with added and removed lines", () => {
    render(<UnifiedDiff diff={"-fail_on: high\n+fail_on: low"} />);
    expect(screen.getByText("+fail_on: low")).toHaveClass("text-ok-text");
    expect(screen.getByText("-fail_on: high")).toHaveClass("text-destructive");
    render(<UnifiedDiff diff="" />);
    expect(screen.getByText("Keine Änderungen.")).toBeInTheDocument();
  });
});
