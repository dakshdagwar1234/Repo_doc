import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { vi, describe, it, expect, beforeEach } from "vitest";
import Home from "./pages/Home";
import Report from "./pages/Report";
import * as api from "./api";

vi.mock("./api");

describe("Repo Doctor frontend", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    api.getExamples.mockResolvedValue([]);
    api.getLimits.mockResolvedValue({
      scans_left_today_for_you: 10,
      scans_left_today_global: 20,
      resets_at: "2026-12-11T00:00:00+00:00",
    });
  });

  it("shows URL validation message for non-GitHub URL", async () => {
    render(
      <MemoryRouter>
        <Home />
      </MemoryRouter>
    );

    const input = screen.getByLabelText(/GitHub Repository URL/i);
    fireEvent.change(input, { target: { value: "https://gitlab.com/a/b" } });
    fireEvent.click(screen.getByRole("button", { name: /Scan/i }));

    expect(
      await screen.findByText(/Please enter a valid GitHub URL starting with https:\/\/github\.com\//i)
    ).toBeInTheDocument();
  });

  it("shows 429 message with local reset time and highlights examples", async () => {
    const resetIso = "2026-12-11T00:00:00+00:00";
    const err429 = new Error("Daily scan limit reached for your IP.");
    err429.status = 429;
    err429.data = { resets_at: resetIso, examples: true };
    api.createScan.mockRejectedValue(err429);

    render(
      <MemoryRouter>
        <Home />
      </MemoryRouter>
    );

    const input = screen.getByLabelText(/GitHub Repository URL/i);
    fireEvent.change(input, { target: { value: "https://github.com/o/r" } });
    fireEvent.click(screen.getByRole("button", { name: /Scan/i }));

    expect(await screen.findByText(/Daily scan limit reached/i)).toBeInTheDocument();
    expect(screen.getByText(/Limits reset at:/i)).toBeInTheDocument();
  });

  it("sorts Report findings by severity and shows rules_only banner", async () => {
    api.getScan.mockResolvedValueOnce({
      id: "11111111-1111-1111-1111-111111111111",
      status: "done",
      cached: false,
      report: {
        repo: "o/r",
        branch: "main",
        sha: "abc1234",
        mode: "full",
        files_scanned: 5,
        files_total: 10,
        counts: { candidates: 3, verified: 3, not_checked: 0 },
        findings: [
          { file: "a.py", line: 1, severity: "low", title: "Low issue", reason: "r1", fix: "f1", evidence: "low()" },
          { file: "b.py", line: 2, severity: "high", title: "High issue", reason: "r2", fix: "f2", evidence: "high()" },
          { file: "c.py", line: 3, severity: "medium", title: "Med issue", reason: "r3", fix: "f3", evidence: "med()" },
        ],
        limitations: "Default branch only.",
      },
    });

    const { unmount } = render(
      <MemoryRouter initialEntries={["/report/111"]}>
        <Routes>
          <Route path="/report/:id" element={<Report />} />
        </Routes>
      </MemoryRouter>
    );

    await waitFor(() => expect(screen.getByText("High issue")).toBeInTheDocument());
    const headings = screen.getAllByRole("heading", { level: 3 }).map((h) => h.textContent);
    expect(headings).toEqual(["High issue", "Med issue", "Low issue"]);
    unmount();

    api.getScan.mockResolvedValueOnce({
      id: "22222222-2222-2222-2222-222222222222",
      status: "done",
      cached: false,
      report: {
        repo: "o/r",
        branch: "main",
        sha: "abc1234",
        mode: "rules_only",
        files_scanned: 5,
        files_total: 10,
        counts: { candidates: 0, verified: 0, not_checked: 0 },
        findings: [],
        rule_matches: [
          { file: "a.py", line: 1, severity: "high", title: "Eval", snippet: "eval(x)" },
        ],
        hidden_low_note: "2 low-severity hints hidden",
        limitations: "Default branch only.",
      },
    });

    render(
      <MemoryRouter initialEntries={["/report/222"]}>
        <Routes>
          <Route path="/report/:id" element={<Report />} />
        </Routes>
      </MemoryRouter>
    );

    expect(
      await screen.findByText(/AI review was unavailable\. These are rule-based matches, not AI-verified/i)
    ).toBeInTheDocument();
    expect(screen.getByText("2 low-severity hints hidden")).toBeInTheDocument();
  });

  it("filters Report findings by severity button", async () => {
    api.getScan.mockResolvedValueOnce({
      id: "33333333-3333-3333-3333-333333333333",
      status: "done",
      cached: false,
      report: {
        repo: "o/r",
        branch: "main",
        sha: "abc1234",
        mode: "full",
        files_scanned: 5,
        files_total: 10,
        counts: { candidates: 2, verified: 2, not_checked: 0 },
        findings: [
          { file: "a.py", line: 1, severity: "high", title: "High issue", reason: "r1", fix: "f1", evidence: "high()" },
          { file: "b.py", line: 2, severity: "low", title: "Low issue", reason: "r2", fix: "f2", evidence: "low()" },
        ],
        limitations: "Default branch only.",
      },
    });

    render(
      <MemoryRouter initialEntries={["/report/333"]}>
        <Routes>
          <Route path="/report/:id" element={<Report />} />
        </Routes>
      </MemoryRouter>
    );

    await waitFor(() => expect(screen.getByText("High issue")).toBeInTheDocument());
    expect(screen.getByText("Low issue")).toBeInTheDocument();

    expect(screen.getByRole("button", { name: "All 2" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "High 1" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Medium 0" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Low 1" })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /^High\b/i }));
    expect(screen.getByText("High issue")).toBeInTheDocument();
    expect(screen.queryByText("Low issue")).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /^All\b/i }));
    expect(screen.getByText("Low issue")).toBeInTheDocument();
  });

  it("shows calm empty state when Report has zero verified findings", async () => {
    api.getScan.mockResolvedValueOnce({
      id: "44444444-4444-4444-4444-444444444444",
      status: "done",
      cached: false,
      report: {
        repo: "o/clean",
        branch: "main",
        sha: "def5678",
        mode: "full",
        files_scanned: 4,
        files_total: 4,
        files_reviewed_by_ai: 4,
        counts: { candidates: 0, verified: 0, not_checked: 0 },
        findings: [],
        limitations: "Default branch only.",
      },
    });

    render(
      <MemoryRouter initialEntries={["/report/444"]}>
        <Routes>
          <Route path="/report/:id" element={<Report />} />
        </Routes>
      </MemoryRouter>
    );

    expect(await screen.findByText("No verified issues in the files reviewed")).toBeInTheDocument();
    expect(screen.getByText(/AI reviewed 4 file\(s\)\./i)).toBeInTheDocument();
  });

  it("shows limits pill from /api/limits values on Home", async () => {
    render(
      <MemoryRouter>
        <Home />
      </MemoryRouter>
    );

    const pill = await screen.findByText(/Scans left today:/i);
    expect(pill).toHaveTextContent("Scans left today: 10 · Global: 20");
  });
});
