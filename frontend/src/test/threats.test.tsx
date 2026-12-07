import { MantineProvider } from "@mantine/core";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, expect, it, vi } from "vitest";
import { api } from "../api/client";
import { theme } from "../design/theme";
import { type ThreatReport, ThreatsPanel } from "../pages/app/Threats";

afterEach(() => vi.restoreAllMocks());
const at = "2026-11-29T10:00:00+00:00";

const report: ThreatReport = {
  files: [{
    path: "wp-content/plugins/seo-tools/seo.php", tier: "likely", tier_label: "Likely malicious", risk_score: 70, risk_level: "critical",
    malware_status: "clean", signatures: [], vendor_status: null, vendor_ref: null, first_seen_at: at, locations: [],
    analysis: {
      mode: "full", score: 70, level: "critical", official_ref: null, analysed_at: at,
      summary: "Critical risk (70/100): runs commands or code sent in web requests.",
      impact: "Anyone who knows the address can run commands on the server.",
      remediation: "Reinstall the plugin or theme this file belongs to.",
      false_positive: { likelihood: "unlikely", reason: "Not found in legitimate WordPress code." },
      indicators: [{ key: "request_exec", weight: 70, title: "Runs commands or code sent in web requests", impact: "x", lines: [{ line: 4, excerpt: "echo shell_exec($c);" }] }],
      functions: ["seo_ping"], obfuscation: { score: 0 }, injected: null, removed_lines: 0,
    },
  }],
  summary: { likely: 1 },
  persistence: {
    checks: [
      { key: "htaccess_handler", label: ".htaccess running other file types as PHP", status: "attention", detail: "1 finding(s)", open_findings: 1 },
      { key: "wp_cron", label: "Malicious WordPress cron jobs", status: "not_checked", detail: "Needs database access.", open_findings: 0 },
    ],
    findings: [{ id: "p1", check: "htaccess_handler", check_label: "x", path: ".htaccess", severity: "critical", title: "Images or text files run as PHP",
      detail: "Remove the directive.", evidence: [{ line: 7, text: "AddHandler application/x-httpd-php .jpg" }], status: "open", first_detected_at: at, resolved_at: null }],
  },
  last_scan_at: at,
};

it("shows tiers, explanations and persistence checks without passing blocked checks", async () => {
  vi.spyOn(api, "get").mockResolvedValue(report);
  render(
    <MantineProvider theme={theme}>
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <MemoryRouter><ThreatsPanel websiteId="w1" /></MemoryRouter>
      </QueryClientProvider>
    </MantineProvider>,
  );
  expect(await screen.findByText("wp-content/plugins/seo-tools/seo.php")).toBeTruthy();
  expect(screen.getAllByText("Likely malicious").length).toBeGreaterThan(0);
  fireEvent.click(screen.getByText("wp-content/plugins/seo-tools/seo.php"));
  expect(await screen.findByText(/line 4: echo shell_exec/)).toBeTruthy();
  expect(screen.getByText("False positive unlikely")).toBeTruthy();
  expect(screen.getByText("Not checked")).toBeTruthy();
  expect(screen.getByText(/7: AddHandler/)).toBeTruthy();
});
