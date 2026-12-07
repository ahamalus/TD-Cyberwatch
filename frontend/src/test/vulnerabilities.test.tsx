import { MantineProvider } from "@mantine/core";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, expect, it, vi } from "vitest";
import { api } from "../api/client";
import { theme } from "../design/theme";
import { SoftwareVulnerabilitiesPanel, type VulnReport } from "../pages/app/Vulnerabilities";

afterEach(() => vi.restoreAllMocks());

const at = "2026-11-29T10:00:00+00:00";
const comp = (slug: string, type: "core" | "plugin" | "theme", classification: string, detail: string, version: string | null = "1.0") => ({
  type, product: `wordpress-${type}`, slug, name: slug, root: "", version, latest_version: "2.0", release_status: "ok",
  outdated: true, classification, detail, vuln_info: "available", evaluated_at: at, open_findings: 0,
});
const providers = [
  { provider: "wordpress_org", label: "wordpress.org (latest versions)", state: "ok", detail: "ok", last_success_at: at },
  { provider: "wordfence", label: "Wordfence Intelligence (known vulnerabilities)", state: "ok", detail: "ok", last_success_at: at },
  { provider: "nvd", label: "NVD (CVE scores and known exploitation)", state: "ok", detail: "ok", last_success_at: at },
];

function renderPanel(report: VulnReport) {
  vi.spyOn(api, "get").mockResolvedValue(report);
  return render(
    <MantineProvider theme={theme}>
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <MemoryRouter><SoftwareVulnerabilitiesPanel websiteId="w1" /></MemoryRouter>
      </QueryClientProvider>
    </MantineProvider>,
  );
}

it("shows classifications, open findings with KEV and remediated history", async () => {
  renderPanel({
    components: [
      comp("hello-dolly", "plugin", "confirmed_vulnerable", "Update to 1.7.3 or later."),
      comp("old-gallery", "plugin", "unsupported", "Closed on wordpress.org."),
      comp("astra", "theme", "outdated", "Older than 2.0."),
    ],
    findings: [
      { id: "f1", product: "wordpress-plugin", root: "", slug: "hello-dolly", external_id: "x", title: "Hello Dolly <= 1.7.2 - File Upload", cve: "CVE-2026-0001",
        cvss_score: 9.8, severity: "critical", confidence: "confirmed", installed_version: "1.7.2", patched_versions: ["1.7.3"],
        references: ["https://example.org/a", "javascript:alert(1)"], status: "open", remediation_note: null, first_detected_at: at, remediated_at: null,
        known_exploited: true, kev_due: "2026-10-26", kev_action: "Apply updates.", nvd_description: "Upload flaw." },
      { id: "f2", product: "wordpress-plugin", root: "", slug: "hello-dolly", external_id: "y", title: "Old XSS", cve: null,
        cvss_score: 5, severity: "medium", confidence: "confirmed", installed_version: "1.0", patched_versions: ["1.1"], references: [], status: "remediated",
        remediation_note: "Updated from 1.0 to 1.7.2, which is not affected.", first_detected_at: at, remediated_at: at,
        known_exploited: false, kev_due: null, kev_action: null, nvd_description: null },
    ],
    summary: { confirmed_vulnerable: 1, unsupported: 1, outdated: 1 },
    vulnerability_data: "available", notes: [], providers, evaluated_at: at,
  });
  expect(await screen.findByText("Hello Dolly <= 1.7.2 - File Upload")).toBeTruthy();
  expect(screen.getByText("Actively exploited")).toBeTruthy();
  expect(screen.getByText(/Fix: update to 1\.7\.3 or later/)).toBeTruthy();
  expect(screen.getByText("Open vulnerabilities (1)")).toBeTruthy();
  expect(screen.getByText("Remediated (1)")).toBeTruthy();
  expect(screen.getAllByText("Unsupported").length).toBeGreaterThan(0);
  expect(screen.getAllByText("theme").length).toBeGreaterThan(0);
  // Untrusted reference links: only http(s) are rendered.
  const links = screen.getAllByRole("link").map((a) => a.getAttribute("href"));
  expect(links).toContain("https://example.org/a");
  expect(links.some((h) => h?.startsWith("javascript"))).toBe(false);
});

it("never presents missing vulnerability information as safe", async () => {
  renderPanel({
    components: [comp("acme", "plugin", "unavailable", "Vulnerability information unavailable: not configured.")],
    findings: [], summary: { unavailable: 1 }, vulnerability_data: "unavailable",
    notes: ["Vulnerability information unavailable: the Wordfence Intelligence source is not configured."],
    providers: providers.map((p) => (p.provider === "wordfence" ? { ...p, state: "not_configured", last_success_at: null } : p)), evaluated_at: at,
  });
  expect(await screen.findByText(/not reported as safe/)).toBeTruthy();
  expect(screen.queryByText("No known issues")).toBeNull();
  expect(screen.queryByText(/No known vulnerabilities affect/)).toBeNull();
  expect(screen.getByText("Not configured")).toBeTruthy();
});
