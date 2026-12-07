import { MantineProvider } from "@mantine/core";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, expect, it, vi } from "vitest";
import { api } from "../api/client";
import { theme } from "../design/theme";
import { type Operation, RemediationApprovalsPage, RemediationOperationPage } from "../pages/app/Remediation";
import { RemediationHistoryPage } from "../pages/ops/RemediationOperations";

afterEach(() => vi.restoreAllMocks());
const at = "2026-12-06T10:00:00+00:00";

function wrap(path: string, route: string, node: ReactNode) {
  return render(
    <MantineProvider theme={theme}>
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <MemoryRouter initialEntries={[path]}><Routes><Route path={route} element={node} /></Routes></MemoryRouter>
      </QueryClientProvider>
    </MantineProvider>,
  );
}

const op = (over: Partial<Operation> = {}): Operation => ({
  id: "op1", reference: "RM-261206-ABC123", kind: "plugin_update", operation: "Update a plugin", risk: "high", status: "pending_approval",
  status_label: "Awaiting approval", status_detail: null, website: { id: "w1", name: "Demo", hostname: "demo.trustdata.ng" }, organisation: "Alpha Ltd",
  component: { name: "Hello Dolly", slug: "hello-dolly" }, from_version: "1.7.2", target_version: "1.7.3", severity: "critical", file_count: 0,
  requested_by: "Engineer", requested_at: at, approved_by: null, approved_at: null, approval_expires_at: null, completed_at: null, ticket_id: "t1",
  db_upgrade: "not_applicable", outcome: null, proposal_hash: "a".repeat(64), can_approve: true, can_roll_back: false, rollback_unavailable_reason: "Nothing has been changed that can be rolled back.",
  proposal: {
    findings: [{ id: "f1", title: "Hello Dolly <= 1.7.2 - Arbitrary File Upload", cve: "CVE-2026-0001", severity: "critical", cvss: 9.8, confidence: "confirmed", classification: "confirmed" }],
    files: [], expected_outcome: "Hello Dolly updated from 1.7.2 to 1.7.3", risks: ["Updates can change behaviour."], rollback_plan: ["The previous folder is kept."],
    checks: [{ key: "target", label: "Target version is newer", ok: true, detail: "1.7.2 → 1.7.3", blocking: false }, { key: "requires_php", label: "Required PHP version", ok: null, detail: "needs PHP 7.4", blocking: false }],
    source: "https://downloads.wordpress.org/plugin/hello-dolly.1.7.3.zip", integrity: "checksums_verified", confirmation: { hostname: true, phrase: null },
    policy: { label: "Update a plugin", backup: true, approval: true },
  },
  backup: null, current_backup: null, events: [{ at, step: "proposed", status: "done", detail: "Proposed by Engineer; pre-checks passed." }], verification: {}, rollback: {},
  ...over,
});

function mockApi(detail: Operation) {
  const post = vi.spyOn(api, "post").mockResolvedValue(detail);
  vi.spyOn(api, "get").mockImplementation(async (path: string) => {
    if (path === "/tenants/t") return { id: "t", name: "Alpha", permissions: ["remediation:read", "remediation:approve"], read_only: false } as never;
    if (path.endsWith("/operations/op1")) return detail as never;
    return { items: [detail], counts: { awaiting_approval: 1, approved: 0, running: 0, resolved: 2, failed: 1, awaiting_db_upgrade: 3, rollbacks: 4, websites_attention: 5, needs_attention: 6 }, can_approve: true } as never;
  });
  return post;
}

it("shows all ten sections and only approves with both acknowledgements and the typed hostname", async () => {
  const post = mockApi(op());
  wrap("/app/t/remediation/op1", "/app/:tenantId/remediation/:opId", <RemediationOperationPage />);
  await screen.findByText("1. Security finding");
  for (const s of ["2. Threat explanation", "3. Proposed remediation", "4. Compatibility assessment", "5. Backup verification", "6. Approval history", "7. Execution progress", "8. Affected files and components", "9. Verification results", "10. Rollback information"]) {
    expect(screen.getByText(s)).toBeTruthy();
  }
  expect(screen.getByText(/published checksums/)).toBeTruthy();
  expect(screen.getByText("No sufficient backup evidence on file.")).toBeTruthy();
  const approve = screen.getByRole("button", { name: "Approve" }) as HTMLButtonElement;
  expect(approve.disabled).toBe(true);
  fireEvent.click(screen.getByLabelText(/reviewed the backup evidence/));
  fireEvent.click(screen.getByLabelText(/I approve exactly this change/));
  fireEvent.change(screen.getByLabelText(/type the website name/), { target: { value: "demo.trustdata.ng" } });
  expect(approve.disabled).toBe(false);
  fireEvent.click(approve);
  await waitFor(() => expect(post).toHaveBeenCalledWith("/tenants/t/remediation/operations/op1/approve", expect.objectContaining({ confirm: true, backup_acknowledged: true, typed_hostname: "demo.trustdata.ng" })));
});

it("asks for the database upgrade and shows a failed rollback's recovery steps", async () => {
  mockApi(op({ status: "awaiting_db_upgrade", status_label: "Files Installed – Awaiting Database Upgrade", can_approve: false,
    rollback: { ok: false, error: "x", recovery_steps: ["Restore the folder from the website's own backup."] } }));
  wrap("/app/t/remediation/op1", "/app/:tenantId/remediation/:opId", <RemediationOperationPage />);
  expect(await screen.findByText("FILES INSTALLED – AWAITING WORDPRESS DATABASE UPGRADE")).toBeTruthy();
  expect(screen.getByRole("button", { name: "The database update is done" })).toBeTruthy();
  expect(screen.getByText(/Restore the folder from the website's own backup/)).toBeTruthy();
});

it("lists proposals with counts in the approval centre", async () => {
  mockApi(op());
  wrap("/app/t/remediation", "/app/:tenantId/remediation", <RemediationApprovalsPage />);
  expect(await screen.findByText("RM-261206-ABC123")).toBeTruthy();
  expect(screen.getByText("Hello Dolly 1.7.2 → 1.7.3")).toBeTruthy();
  expect(screen.getByText("Awaiting approval", { selector: ".mantine-Badge-label" })).toBeTruthy();
  for (const t of ["Pending approvals", "Approved", "In progress", "Successful", "Failed", "Database upgrades pending", "Rollbacks", "Websites needing attention"]) {
    expect(screen.getAllByText(t).length).toBeGreaterThan(0);
  }
  expect(screen.getByText("6 change(s)")).toBeTruthy();
});

it("sends the history filters to the API and the export link", async () => {
  mockApi(op());
  const get = vi.mocked(api.get);
  wrap("/app/t/remediation", "/app/:tenantId/remediation", <RemediationApprovalsPage />);
  await screen.findByText("RM-261206-ABC123");
  fireEvent.change(screen.getByLabelText("Component"), { target: { value: "hello-dolly" } });
  fireEvent.click(screen.getByText("Attention"));
  await waitFor(() => expect(get).toHaveBeenCalledWith("/tenants/t/remediation/operations", expect.objectContaining({ component: "hello-dolly", status: "attention" })));
  const link = screen.getByRole("link", { name: "Export history (CSV)" }) as HTMLAnchorElement;
  expect(link.href).toContain("component=hello-dolly");
  expect(link.href).toContain("status=attention");
});

it("shows the read-only remediation history to auditors", async () => {
  vi.spyOn(api, "get").mockResolvedValue({ items: [op({ status: "resolved", status_label: "Resolved", approved_by: "Owner" })], counts: { awaiting_approval: 0 } } as never);
  const post = vi.spyOn(api, "post");
  wrap("/admin/remediation-history", "/admin/remediation-history", <RemediationHistoryPage />);
  expect(await screen.findByText("RM-261206-ABC123")).toBeTruthy();
  expect(screen.getByText("Engineer / Owner")).toBeTruthy();
  expect(screen.queryByRole("button")).toBeNull();
  expect(post).not.toHaveBeenCalled();
  expect(vi.mocked(api.get).mock.calls.every(([p]) => p === "/ops/remediation/operations")).toBe(true);
});
