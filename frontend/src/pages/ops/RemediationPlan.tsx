/**
 * Remediation plans (staff): the plan for one service request (build, run steps, mark manual steps, verify) and
 * the Remediation Centre listing every plan. Plan contents are site data: only the assigned engineer holding the
 * customer's access grant sees them; the Centre shows progress and outcomes only.
 */
import { Alert, Anchor, Box, Button, Card, Group, Modal, SegmentedControl, Stack, Text, Textarea } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { api, errorMessage } from "../../api/client";
import { fmtDateTime, fmtRelative } from "../../components/format";
import { type Plan, type PlanStep, PlanResult, PlanStatus, StepStatus, Verification } from "../../components/plan";
import { DataTable, EmptyState, PageHeader, Section } from "../../components/ui";
import { OperationsCentreTable } from "./RemediationOperations";

const onError = (e: unknown) => notifications.show({ color: "threat", title: "Action failed", message: errorMessage(e) });

export function RemediationPlanSection({ ticketId }: { ticketId: string }) {
  const base = `/ops/service-desk/${ticketId}/remediation-plan`;
  const q = useQuery({ queryKey: ["desk-plan", ticketId], queryFn: () => api.get<{ allowed: boolean; blocked: string | null; plan: Plan | null }>(base),
    refetchInterval: (query) => (query.state.data?.plan?.status === "verifying" ? 10_000 : false) });
  const [marking, setMarking] = useState<{ step: PlanStep; skip: boolean } | null>(null);
  const done = () => q.refetch();
  const build = useMutation({ mutationFn: () => api.post(base, {}), onSuccess: done, onError });
  const runAll = useMutation({ mutationFn: () => api.post<{ result: { done: number; failed: number } }>(`${base}/run-all`, {}),
    onSuccess: (r) => { done(); notifications.show({ color: r.result.failed ? "amber" : "secure", title: "Automated steps run", message: `${r.result.done} done, ${r.result.failed} failed.` }); }, onError: (e) => { done(); onError(e); } });
  const run = useMutation({ mutationFn: (id: string) => api.post(`${base}/steps/${id}/run`, {}), onSuccess: done, onError: (e) => { done(); onError(e); } });
  const verify = useMutation({ mutationFn: () => api.post(`${base}/verify`, {}), onSuccess: () => { done(); notifications.show({ color: "cyber", title: "Verification scan started", message: "Each step is checked when the scan finishes." }); }, onError });
  const d = q.data;
  if (!d) return null;
  const plan = d.plan;
  const open = plan && ["draft", "in_progress", "needs_attention"].includes(plan.status);
  return (
    <Section
      title="Remediation plan"
      description="Every step to clean and secure the website, in a safe order: investigate first, remove backdoors, restore official files, fix permissions; manual steps for configuration lines, updates and passwords. Verify runs a new scan and checks each step."
      actions={d.allowed ? (
        <Group gap="xs">
          {plan && open && plan.automated_pending > 0 && (
            <Button size="xs" loading={runAll.isPending} onClick={() => window.confirm(`Run ${plan.automated_pending} automated step(s)? Each keeps a copy for undo.`) && runAll.mutate()}>Run automated steps</Button>
          )}
          {plan && open && <Button size="xs" variant="light" loading={verify.isPending} onClick={() => verify.mutate()}>Verify</Button>}
          <Button size="xs" variant="default" loading={build.isPending} onClick={() => (!plan || window.confirm("Build a new plan from the latest findings? The current plan is replaced.")) && build.mutate()}>{plan ? "Rebuild" : "Build plan"}</Button>
        </Group>
      ) : undefined}
    >
      {!d.allowed ? <Alert color="gray" variant="light">{d.blocked}</Alert> : !plan ? (
        <Text size="sm" c="dimmed">No plan yet. Build one from the latest scan findings.</Text>
      ) : (
        <Stack gap="xs">
          <Group gap="xs">
            <PlanStatus s={plan.status} />
            {plan.outcome && <PlanResult r={plan.outcome.result} />}
            <Text size="xs" c="dimmed">Created {fmtDateTime(plan.created_at)}{plan.verified_at ? ` · verified ${fmtRelative(plan.verified_at)}` : ""}</Text>
          </Group>
          {plan.outcome && <Alert color={plan.outcome.result === "verified" ? "secure" : plan.outcome.result === "partial" ? "amber" : "threat"} variant="light">{plan.outcome.summary} Malware: {plan.outcome.cleaned}. {plan.outcome.secured}.</Alert>}
          {plan.steps.map((s) => (
            <Card key={s.id} p="xs" shadow="none" withBorder>
              <Group justify="space-between" wrap="nowrap" align="flex-start">
                <Box miw={0}>
                  <Text size="sm" fw={600} style={{ wordBreak: "break-all" }}>{s.position + 1}. {s.title}</Text>
                  <Text size="xs" c="dimmed">{s.reason}</Text>
                  {s.blocked_reason && <Text size="xs" c="var(--mantine-color-amber-text)">{s.blocked_reason}</Text>}
                  {s.error && <Text size="xs" c="var(--mantine-color-threat-text)">{s.error}</Text>}
                  {s.note && <Text size="xs">Note: {s.note}</Text>}
                  {s.quarantine_location && <Text size="xs" c="dimmed">Moved to <span className="cw-mono">{s.quarantine_location}</span> (outside the web root)</Text>}
                  {s.verification !== "pending" && s.verification_detail && <Text size="xs">Verification: {s.verification_detail}</Text>}
                </Box>
                <Stack gap={4} align="flex-end" style={{ flexShrink: 0 }}>
                  <Group gap={4} wrap="nowrap"><StepStatus s={s.status} />{s.verification !== "pending" && <Verification v={s.verification} />}</Group>
                  {open && s.automated && ["pending", "failed"].includes(s.status) && (
                    <Button size="compact-xs" loading={run.isPending && run.variables === s.id} onClick={() => run.mutate(s.id)}>{s.status === "failed" ? "Retry" : "Run"}</Button>
                  )}
                  {open && !s.automated && ["pending", "blocked"].includes(s.status) && (
                    <Group gap={4}>
                      <Button size="compact-xs" variant="light" onClick={() => setMarking({ step: s, skip: false })}>Mark done</Button>
                      <Button size="compact-xs" variant="subtle" color="gray" onClick={() => setMarking({ step: s, skip: true })}>Skip</Button>
                    </Group>
                  )}
                </Stack>
              </Group>
            </Card>
          ))}
        </Stack>
      )}
      <MarkModal base={base} marking={marking} onClose={() => setMarking(null)} onDone={done} />
    </Section>
  );
}

function MarkModal({ base, marking, onClose, onDone }: { base: string; marking: { step: PlanStep; skip: boolean } | null; onClose: () => void; onDone: () => void }) {
  const [note, setNote] = useState("");
  const save = useMutation({
    mutationFn: () => api.post(`${base}/steps/${marking?.step.id}/mark`, { note, skip: marking?.skip }),
    onSuccess: () => { setNote(""); onDone(); onClose(); },
    onError,
  });
  return (
    <Modal opened={!!marking} onClose={onClose} title={marking?.skip ? "Skip this step" : "Mark this step done"}>
      <Text size="sm" mb="sm">{marking?.step.title}</Text>
      <Textarea label={marking?.skip ? "Why is it skipped? (required)" : "Note (optional)"} value={note} onChange={(e) => setNote(e.currentTarget.value)} maxLength={1000} />
      <Text size="xs" c="dimmed" mt="xs">The verification scan still checks the result where it can.</Text>
      <Group justify="flex-end" mt="md">
        <Button variant="default" onClick={onClose}>Cancel</Button>
        <Button disabled={!!marking?.skip && !note.trim()} loading={save.isPending} onClick={() => save.mutate()}>Save</Button>
      </Group>
    </Modal>
  );
}

interface CentreRow {
  id: string;
  tenant: string;
  website: string;
  ticket_id: string | null;
  ticket_reference: string | null;
  status: string;
  updated_at: string;
  verified_at: string | null;
  result: string | null;
  counts: Record<string, number>;
}

export function RemediationCentrePage() {
  const [status, setStatus] = useState("open");
  const q = useQuery({ queryKey: ["remediation-centre", status], queryFn: () => api.get<{ items: CentreRow[] }>("/ops/remediation", status === "all" ? {} : { status }) });
  return (
    <>
      <PageHeader title="Remediation Centre" description="Every clean-up plan: progress of its steps and the outcome of the verification scan. Open a request to work on its plan."
        actions={<SegmentedControl value={status} onChange={setStatus} data={[{ value: "open", label: "Open" }, { value: "needs_attention", label: "Needs attention" }, { value: "verified", label: "Verified" }, { value: "all", label: "All" }]} aria-label="Plan status" />} />
      <Card>
        <DataTable<CentreRow>
          rows={q.data?.items}
          loading={q.isLoading}
          error={q.error}
          rowKey={(r) => r.id}
          empty={<EmptyState title="No plans" description="Plans are built from a service request (Service Desk → request → Remediation plan)." />}
          columns={[
            { key: "site", header: "Website", render: (r) => <Box><Text size="sm" fw={600}>{r.website}</Text><Text size="xs" c="dimmed">{r.tenant}</Text></Box> },
            { key: "req", header: "Request", render: (r) => r.ticket_id ? <Anchor component={Link} to={`/ops/service-desk/${r.ticket_id}`} size="sm">{r.ticket_reference}</Anchor> : "—" },
            { key: "status", header: "Status", render: (r) => <Group gap={4}><PlanStatus s={r.status} />{r.result && <PlanResult r={r.result} />}</Group> },
            { key: "steps", header: "Steps", render: (r) => <Text size="sm">{(r.counts.done ?? 0) + (r.counts.manual_done ?? 0)} of {r.counts.total ?? 0} done{r.counts.failed ? `, ${r.counts.failed} failed` : ""}{r.counts.blocked ? `, ${r.counts.blocked} blocked` : ""}</Text>, visibleFrom: "sm" },
            { key: "verified", header: "Verified", render: (r) => <Text size="sm">{(r.counts.v_verified ?? 0)} ok{r.counts.v_still_present ? `, ${r.counts.v_still_present} still present` : ""}{r.counts.v_reappeared ? `, ${r.counts.v_reappeared} came back` : ""}</Text>, visibleFrom: "md" },
            { key: "updated", header: "Updated", render: (r) => <Text size="sm">{fmtRelative(r.updated_at)}</Text>, visibleFrom: "lg" },
          ]}
        />
      </Card>
      <Box mt="md"><OperationsCentreTable /></Box>
    </>
  );
}

interface PlatformIndicator { type: string; value: string; organisations: number; websites: number; first: string; last: string; level?: string }

/** Investigation Centre (staff): indicators seen in several organisations (counts only) and open cases. */
export function OpsInvestigationCentrePage() {
  const q = useQuery({ queryKey: ["ops-investigation-centre"], queryFn: () => api.get<{ indicators: PlatformIndicator[]; cases: { id: string; tenant: string; reference: string; kind: string | null; members: number; updated_at: string }[] }>("/ops/investigation-centre") });
  return (
    <>
      <PageHeader title="Investigation Centre" description="Attacker addresses and malicious files seen in two or more organisations (counts only, no organisation names), and every organisation's open investigation cases." />
      <Stack>
        <Section title="Indicators across organisations">
          <DataTable<PlatformIndicator>
            rows={q.data?.indicators}
            loading={q.isLoading}
            error={q.error}
            rowKey={(i) => `${i.type}:${i.value}`}
            empty={<EmptyState title="Nothing seen in more than one organisation" />}
            columns={[
              { key: "type", header: "Type", render: (i) => <Text size="sm">{i.type}</Text> },
              { key: "value", header: "Value", render: (i) => <Text size="sm" className="cw-mono" style={{ wordBreak: "break-all" }}>{i.type === "file content" ? `${i.value.slice(0, 16)}…` : i.value}</Text> },
              { key: "orgs", header: "Organisations", render: (i) => <Text size="sm">{i.organisations}</Text> },
              { key: "sites", header: "Websites", render: (i) => <Text size="sm">{i.websites}</Text>, visibleFrom: "sm" },
              { key: "last", header: "Last seen", render: (i) => <Text size="sm">{fmtRelative(i.last)}</Text>, visibleFrom: "md" },
            ]}
          />
        </Section>
        <Section title="Open cases">
          <DataTable
            rows={q.data?.cases}
            loading={q.isLoading}
            rowKey={(c) => c.id}
            empty={<EmptyState title="No open cases" />}
            columns={[
              { key: "org", header: "Organisation", render: (c) => <Text size="sm">{c.tenant}</Text> },
              { key: "ref", header: "Case", render: (c) => <Text size="sm">{c.reference}</Text> },
              { key: "kind", header: "Likely explanation", render: (c) => <Text size="sm">{c.kind ? c.kind.replace(/_/g, " ") : "—"}</Text> },
              { key: "n", header: "Findings", render: (c) => <Text size="sm">{c.members}</Text>, visibleFrom: "sm" },
              { key: "upd", header: "Updated", render: (c) => <Text size="sm">{fmtRelative(c.updated_at)}</Text>, visibleFrom: "md" },
            ]}
          />
        </Section>
      </Stack>
    </>
  );
}
