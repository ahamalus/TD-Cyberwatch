import { MantineProvider } from "@mantine/core";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import type { ReactNode } from "react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, expect, it, vi } from "vitest";
import * as auth from "../api/auth";
import { api } from "../api/client";
import { theme } from "../design/theme";
import { CaseDetailPage, InvestigationCentrePage } from "../pages/app/Investigations";

afterEach(() => vi.restoreAllMocks());
const at = "2026-11-30T10:00:00+00:00";

function wrap(node: ReactNode, path = "/") {
  return render(
    <MantineProvider theme={theme}>
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <MemoryRouter initialEntries={[path]}>
          <Routes>
            <Route path="/" element={node} />
            <Route path="/app/t1/investigations/cases/:caseId" element={node} />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>
    </MantineProvider>,
  );
}

const lead = {
  key: "k1", title: "Attack through the vulnerable plugin seo-tools", severity: "critical", first_at: at, last_at: at, websites: ["Site"],
  hypothesis: { kind: "vulnerable_component", confidence: "high", title: "Attack through the vulnerable plugin seo-tools", detail: "Update or remove it." },
  reasons: ["file belongs to the vulnerable plugin seo-tools", "same file wp-content/plugins/seo-tools/seo.php"],
  members: [
    { id: "code_risk:1", kind: "code_risk", at, website: "Site", severity: "critical", title: "Risky code (critical, 70/100): seo.php", status: null },
    { id: "vulnerability:2", kind: "vulnerability", at, website: "Site", severity: "critical", title: "Known vulnerability in seo-tools", status: "open" },
  ],
  case: null,
};

it("shows leads with the reasons for each link and lets a manager open a case", async () => {
  vi.spyOn(auth, "useTenantId").mockReturnValue("t1");
  vi.spyOn(auth, "useCan").mockReturnValue(() => true);
  vi.spyOn(api, "get").mockImplementation(async (url: string) => (url.endsWith("/leads") ? { items: [lead] } : { items: [] }) as never);
  wrap(<InvestigationCentrePage />);
  expect((await screen.findAllByText("Attack through the vulnerable plugin seo-tools")).length).toBeGreaterThan(0);
  expect(screen.getByText("file belongs to the vulnerable plugin seo-tools")).toBeTruthy();
  expect(screen.getByText("Risky code")).toBeTruthy();
  expect(screen.getByRole("button", { name: "Open case" })).toBeTruthy();
});

it("shows a case with its explanation, findings, notes and conclusion", async () => {
  vi.spyOn(auth, "useTenantId").mockReturnValue("t1");
  vi.spyOn(auth, "useCan").mockReturnValue(() => true);
  vi.spyOn(api, "get").mockResolvedValue({
    id: "c1", reference: "CASE-0001", title: lead.title, status: "open", website_id: "w1", website: "Site",
    hypothesis: { ...lead.hypothesis, reasons: lead.reasons }, member_list: lead.members,
    notes: [{ at, by_name: "Ada", text: "Installed from a nulled zip." }], conclusion: null, investigation: null,
  } as never);
  wrap(<CaseDetailPage />, "/app/t1/investigations/cases/c1");
  expect((await screen.findAllByText(/CASE-0001/)).length).toBeGreaterThan(0);
  expect(screen.getByText(/Likely explanation: Attack through/)).toBeTruthy();
  expect(screen.getByText("Installed from a nulled zip.")).toBeTruthy();
  expect(screen.getByRole("button", { name: "Run investigation" })).toBeTruthy();
  expect((screen.getByRole("button", { name: "Close case" }) as HTMLButtonElement).disabled).toBe(true);
});
