import { MantineProvider } from "@mantine/core";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import type { ReactNode } from "react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, expect, it, vi } from "vitest";
import { api } from "../api/client";
import type { Plan } from "../components/plan";
import { theme } from "../design/theme";
import { CustomerPlan } from "../pages/app/PlanView";
import { RemediationCentrePage, RemediationPlanSection } from "../pages/ops/RemediationPlan";

afterEach(() => vi.restoreAllMocks());
const at = "2026-11-30T10:00:00+00:00";

function wrap(node: ReactNode) {
  return render(
    <MantineProvider theme={theme}>
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <MemoryRouter>{node}</MemoryRouter>
      </QueryClientProvider>
    </MantineProvider>,
  );
}

const step = (over: Partial<Plan["steps"][number]>): Plan["steps"][number] => ({
  id: "s", position: 0, kind: "malware_file", action: "quarantine", automated: true, path: "x.php", title: "Quarantine x.php", reason: "likely malicious",
  blocked_reason: null, status: "pending", error: null, note: null, done_at: null, verification: "pending", verification_detail: null, quarantine_location: null, ...over,
});

const plan: Plan = {
  id: "p1", status: "needs_attention", created_at: at, verification_requested_at: at, verified_at: at,
  outcome: { result: "failed", summary: "Some problems are still there or came back.", counts: { verified: 1, still_present: 1 }, cleaned: "Cleaned", secured: "Not secured", score: 80 },
  progress: { done: 1, pending: 1, blocked: 1 },
  automated_pending: 1,
  steps: [
    step({ id: "a", status: "done", verification: "verified", verification_detail: "No longer in the website.", quarantine_location: "/home/u/.cyberwatch-quarantine/x.php.quarantined" }),
    step({ id: "b", position: 1, kind: "config", action: "manual", automated: false, title: "Edit .htaccess: Images run as PHP", verification: "still_present", verification_detail: "The scan still finds it." }),
    step({ id: "c", position: 2, kind: "component", action: "update_component", automated: false, status: "blocked", title: "Update Hello Dolly", blocked_reason: "Updating needs the CyberWatch WordPress plugin connector." }),
    step({ id: "d", position: 3, kind: "permissions", action: "fix_permissions", title: "Remove write access for others from cache (777 -> 755)" }),
  ],
};

it("shows the engineer the plan with run, manual and verification states", async () => {
  vi.spyOn(api, "get").mockResolvedValue({ allowed: true, blocked: null, plan });
  wrap(<RemediationPlanSection ticketId="t1" />);
  expect(await screen.findByText("Needs attention")).toBeTruthy();
  expect(screen.getByText("Problems remain")).toBeTruthy();
  expect(screen.getByText(/outside the web root/)).toBeTruthy();
  expect(screen.getByText("Still present")).toBeTruthy();
  expect(screen.getByText("Blocked")).toBeTruthy();
  expect(screen.getByRole("button", { name: "Run automated steps" })).toBeTruthy();
  expect(screen.getAllByRole("button", { name: "Mark done" }).length).toBe(2);
  expect(screen.getByRole("button", { name: "Run" })).toBeTruthy();
});

it("tells other staff why they cannot see the plan", async () => {
  vi.spyOn(api, "get").mockResolvedValue({ allowed: false, blocked: "Only the engineer assigned to the request can change files.", plan: null });
  wrap(<RemediationPlanSection ticketId="t1" />);
  expect(await screen.findByText(/Only the engineer assigned/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Build plan" })).toBeNull();
});

it("shows the customer a read-only plan", async () => {
  vi.spyOn(api, "get").mockResolvedValue({ plan });
  wrap(<CustomerPlan tid="t" ticketId="t1" />);
  expect(await screen.findByText("Clean-up plan")).toBeTruthy();
  expect(screen.getByText("No longer in the website.")).toBeTruthy();
  expect(screen.queryByRole("button")).toBeNull();
});

it("lists plans in the Remediation Centre", async () => {
  vi.spyOn(api, "get").mockResolvedValue({ items: [{ id: "p1", tenant: "Acme", website: "acme.ng", ticket_id: "t1", ticket_reference: "SR-1", status: "verified", updated_at: at, verified_at: at, result: "verified", counts: { total: 5, done: 4, manual_done: 1, v_verified: 5 } }] });
  wrap(<RemediationCentrePage />);
  expect(await screen.findByText("acme.ng")).toBeTruthy();
  expect(screen.getByText("Verified clean")).toBeTruthy();
  expect(screen.getByText("5 of 5 done")).toBeTruthy();
});
