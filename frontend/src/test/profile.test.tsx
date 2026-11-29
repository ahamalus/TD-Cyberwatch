import { MantineProvider } from "@mantine/core";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import type { ReactNode } from "react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, expect, it, vi } from "vitest";
import * as auth from "../api/auth";
import { api } from "../api/client";
import type { FleetSecurity } from "../api/types";
import { theme } from "../design/theme";
import { FleetSecuritySection } from "../pages/app/FleetSecurity";
import { WebsiteProfilePage } from "../pages/app/Profile";

afterEach(() => vi.restoreAllMocks());
const at = "2026-11-30T10:00:00+00:00";

function wrap(node: ReactNode, path = "/") {
  return render(
    <MantineProvider theme={theme}>
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <MemoryRouter initialEntries={[path]}>
          <Routes><Route path="/" element={node} /><Route path="/app/t1/websites/:websiteId/profile" element={node} /></Routes>
        </MemoryRouter>
      </QueryClientProvider>
    </MantineProvider>,
  );
}

const fleet: FleetSecurity = {
  average_score: 74, average_grade: "C", grades: { A: 1, B: 0, C: 0, D: 0, F: 1 }, unscored: 0,
  cleaned: { infected: 1, clean: 1 }, secured: { not_secured: 1, not_verified: 1 },
  websites: [
    { id: "w2", name: "Hacked site", hostname: "h", score: 48, grade: "F", trend_7d: -52, cleaned: "infected", cleaned_label: "Infected", secured: "not_secured", top_issue: "Malicious or risky code" },
    { id: "w1", name: "Clean site", hostname: "c", score: 100, grade: "A", trend_7d: null, cleaned: "clean", cleaned_label: "Clean", secured: "not_verified", top_issue: null },
  ],
  trend: [], risky_files: { confirmed: 1 }, software: { confirmed_vulnerable: 2 }, open_vulnerabilities: 2, open_persistence: 1, open_plans: 0, open_cases: 0,
  recommendations: [{ priority: "urgent", title: "Remove malicious code from 1 file(s)", why: "Attackers can use it.", cyberwatch_can_fix: "yes", target: "websites/w2?tab=threats", website_id: "w2", website: "Hacked site" }],
};

it("ranks websites weakest first with malware and secured status and next actions", () => {
  wrap(<FleetSecuritySection s={fleet} base="/app/t1" />);
  expect(screen.getByLabelText("Average security score 74 out of 100")).toBeTruthy();
  const links = screen.getAllByRole("link").map((a) => a.textContent);
  expect(links.indexOf("Hacked site")).toBeLessThan(links.indexOf("Clean site"));
  expect(screen.getByText("Infected")).toBeTruthy();
  expect(screen.getByText("Remove malicious code from 1 file(s)").getAttribute("href")).toBe("/app/t1/websites/w2?tab=threats");
  expect(screen.getByText("Vulnerable or unsupported software")).toBeTruthy();
});

it("shows the website security profile", async () => {
  vi.spyOn(auth, "useTenantId").mockReturnValue("t1");
  vi.spyOn(api, "get").mockResolvedValue({
    website: { id: "w2", name: "Hacked site", url: "https://h.example", environment: "production", hosting: "Main", platform: "WordPress 6.7.1", verification: "verified", last_scan_at: at, baseline_at: at },
    security: { score: 48, grade: "F", reason: null, trend_7d: null, history: [], executive_summary: "Hacked site scores 48/100 (grade F).",
      technical_summary: [], cleaned: { status: "infected", label: "Infected", detail: "" },
      secured: { status: "not_secured", label: "Not secured: No active malware", checks: [{ key: "wp_cron", label: "Malicious WordPress cron jobs", status: "not_checked", detail: "Needs database access." }] },
      components: [{ key: "malware", label: "Malicious or risky code", deduction: 40, cap: 60, items: ["cache.php (confirmed)"], detail: "" }] },
    recommendations: fleet.recommendations,
    software: { summary: {}, vulnerability_data: "unavailable", notes: ["Vulnerability information unavailable: not configured."], issues: [], total: 3, open_findings: [] },
    threats: { summary: {}, files: [{ path: "wp-content/uploads/cache.php", tier: "confirmed", tier_label: "Confirmed malicious", risk_score: 70, risk_level: "critical", summary: "Critical risk" }],
      persistence_checks: [{ key: "php_in_uploads", label: "PHP files in upload folders", status: "attention" }], open_persistence: [] },
    incidents: { open_by_severity: {}, open_total: 1, recent: [{ id: "i1", reference: "INC-00001", title: "Malware", severity: "critical", status: "new" }] },
    remediation: null, cases: [], coverage: { overall: "full", checks: [], reasons: [] },
    availability: { status: "up", checked_at: at, tls: "valid", tls_expires_at: at }, activity: [],
  } as never);
  wrap(<WebsiteProfilePage />, "/app/t1/websites/w2/profile");
  expect(await screen.findByText("Security profile: Hacked site")).toBeTruthy();
  expect(screen.getByText("WordPress 6.7.1")).toBeTruthy();
  expect(screen.getByText("−40")).toBeTruthy();
  expect(screen.getByText("Not checked")).toBeTruthy();
  expect(screen.getByText(/Vulnerability information unavailable/)).toBeTruthy();
  expect(screen.getByRole("button", { name: /Print or save as PDF/ })).toBeTruthy();
});
