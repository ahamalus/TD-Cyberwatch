import { MantineProvider } from "@mantine/core";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen } from "@testing-library/react";
import type { ReactNode } from "react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, expect, it, vi } from "vitest";
import * as auth from "../api/auth";
import { api } from "../api/client";
import type { ThreatExplanation } from "../api/types";
import { theme } from "../design/theme";
import { IncidentExplanation } from "../pages/app/IncidentExplanation";
import { SecurityPosture, type SecurityReport } from "../pages/app/Security";

afterEach(() => vi.restoreAllMocks());

function wrap(node: ReactNode) {
  return render(
    <MantineProvider theme={theme}>
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <MemoryRouter>{node}</MemoryRouter>
      </QueryClientProvider>
    </MantineProvider>,
  );
}

const report: SecurityReport = {
  score: 48, grade: "F", reason: null,
  components: [{ key: "malware", label: "Malicious or risky code", deduction: 40, cap: 60, items: ["wp-content/uploads/cache.php (confirmed)"], detail: "1 file" }],
  cleaned: { status: "infected", label: "Infected", detail: "1 file(s) with malicious code" },
  secured: {
    status: "not_secured", label: "Not secured: No active malware; Passwords and keys changed after the compromise", compromise_at: "2026-11-29T10:00:00Z", attestations: [],
    checks: [
      { key: "malware", label: "No active malware", status: "fail", detail: "1 file" },
      { key: "wp_cron", label: "Malicious WordPress cron jobs", status: "not_checked", detail: "Needs database access" },
      { key: "credentials", label: "Passwords and keys changed after the compromise", status: "missing", detail: "Not yet confirmed" },
    ],
  },
  history: [], trend_7d: -52,
  executive_summary: "Site scores 48/100 (grade F) and is at serious risk.",
  technical_summary: ["-40 Malicious or risky code: wp-content/uploads/cache.php (confirmed)"],
};

it("shows score, separate cleaned and secured statuses, and asks for confirmation of clean-up steps", async () => {
  vi.spyOn(api, "get").mockResolvedValue(report);
  vi.spyOn(auth, "useCan").mockReturnValue(() => true);
  vi.spyOn(auth, "useTenantId").mockReturnValue("t1");
  wrap(<SecurityPosture websiteId="w1" />);
  expect(await screen.findByText("Grade F")).toBeTruthy();
  expect(screen.getByText("Infected")).toBeTruthy();
  expect(screen.getByText("Not secured")).toBeTruthy();
  expect(screen.getByText("Not checked")).toBeTruthy();
  expect(screen.getByText("Needs confirmation")).toBeTruthy();
  expect(screen.getByText(/at serious risk/)).toBeTruthy();
  fireEvent.click(screen.getByText("Technical"));
  expect(screen.getByText(/-40 Malicious or risky code/)).toBeTruthy();
  expect(screen.getByRole("button", { name: "Confirm steps done" })).toBeTruthy();
});

const explanation: ThreatExplanation = {
  kind: "malware",
  technical: { what: "Antivirus signature match in x.php", where: ["wp-content/uploads/x.php"], why: "Backdoor.", fix: ["Do not open the file.", "Quarantine it."],
    can_we_fix: { answer: "yes", how: "CyberWatch can quarantine the file." }, verify: "A new scan shows the file gone." },
  executive: { headline: "Malicious code is on the website.", business_impact: "Google may blacklist the site.", action_needed: "Authorise CyberWatch to fix it.",
    urgency: "immediate", urgency_text: "Act today.", confidence: "CyberWatch is confident about this finding." },
};

it("explains an incident for administrators and for executives", () => {
  wrap(<IncidentExplanation e={explanation} />);
  expect(screen.getByText("CyberWatch can fix this")).toBeTruthy();
  expect(screen.getByText("Quarantine it.")).toBeTruthy();
  expect(screen.getByText("A new scan shows the file gone.")).toBeTruthy();
  fireEvent.click(screen.getByText("Executive"));
  expect(screen.getByText("Act today.")).toBeTruthy();
  expect(screen.getByText("Google may blacklist the site.")).toBeTruthy();
});
