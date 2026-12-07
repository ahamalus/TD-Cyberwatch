/**
 * Controlled remediation (staff): the assigned engineer proposes changes for the request's website, executes them
 * once the customer has approved that exact change, and can roll them back. The Remediation Centre lists every
 * operation (no file details).
 */
import { Alert, Anchor, Badge, Box, Button, Card, Group, Select, Stack, Text, TextInput, Textarea } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { api, errorMessage } from "../../api/client";
import { fmtRelative } from "../../components/format";
import { DataTable, EmptyState, PageHeader, Section } from "../../components/ui";
import { type Backup, type Operation, OpStatus, RiskBadge } from "../app/Remediation";

const onError = (e: unknown) => notifications.show({ color: "threat", title: "Action failed", message: errorMessage(e) });

interface Candidate { product: string; slug: string; root: string; name: string; installed: string | null; fix_version: string | null; latest: string | null; suggested_target: string | null; open_findings: number; manual_only: boolean; kind: string }

export function RemediationOperationsSection({ ticketId }: { ticketId: string }) {
  const base = `/ops/service-desk/${ticketId}/remediation`;
  const q = useQuery({ queryKey: ["desk-ops", ticketId], queryFn: () => api.get<{ blocked: string | null; items: Operation[]; update_candidates: Candidate[]; backups: Backup[] }>(`${base}/operations`) });
  const done = () => q.refetch();
  const propose = useMutation({ mutationFn: (body: Record<string, unknown>) => api.post<Operation>(`${base}/operations`, body),
    onSuccess: (op) => { done(); notifications.show({ color: "cyber", title: `Proposed ${op.reference}`, message: "The customer must approve it before anything changes." }); }, onError });
  const execute = useMutation({ mutationFn: (id: string) => api.post<Operation>(`${base}/operations/${id}/execute`, {}),
    onSuccess: (op) => { done(); notifications.show({ color: ["failed", "rollback_failed", "rolled_back"].includes(op.status) ? "threat" : "secure", title: `${op.reference}: ${op.status_label}`, message: op.status_detail ?? "" }); }, onError: (e) => { done(); onError(e); } });
  const rollback = useMutation({ mutationFn: (id: string) => api.post<Operation>(`${base}/operations/${id}/rollback`, {}), onSuccess: done, onError: (e) => { done(); onError(e); } });
  const check = useMutation({ mutationFn: () => api.post<Backup>(`${base}/backup-check`, {}), onSuccess: (b) => { done(); notifications.show({ color: b.sufficient ? "secure" : "amber", title: b.level_label, message: b.detail ?? "" }); }, onError });
  const [kind, setKind] = useState<string | null>(null);
  const [field, setField] = useState("");
  const d = q.data;
  if (!d) return null;
  const submitOther = () => {
    if (kind === "file_quarantine") propose.mutate({ kind, files: field.split(/\n+/).map((p) => p.trim()).filter(Boolean).map((path) => ({ path })) });
    else if (kind === "folder_quarantine") propose.mutate({ kind, folder: field.trim() });
    else if (kind) {
      const [product, slug] = field.trim().split(":");
      propose.mutate({ kind, product: product === "theme" ? "wordpress-theme" : "wordpress-plugin", slug });
    }
  };
  return (
    <Section title="Controlled changes" description="Updates, disabling, removal and quarantine. Each change needs the customer's approval for exactly that change and recent backup evidence; it is verified after the next scan and can be rolled back."
      actions={!d.blocked ? <Button size="xs" variant="default" loading={check.isPending} onClick={() => check.mutate()}>Check cPanel backups</Button> : undefined}>
      {d.blocked ? <Alert color="gray" variant="light">{d.blocked}</Alert> : (
        <Stack gap="sm">
          {d.backups[0] && <Text size="xs" c="dimmed">Latest backup evidence: {d.backups[0].level_label} · {d.backups[0].fresh ? "recent" : "too old"} · {fmtRelative(d.backups[0].created_at)}</Text>}
          {d.update_candidates.length > 0 && (
            <Stack gap={4}>
              <Text size="sm" fw={600}>Components to update</Text>
              {d.update_candidates.map((c) => (
                <Group key={`${c.root}${c.slug}`} justify="space-between" wrap="nowrap">
                  <Text size="sm">{c.name} {c.installed} → {c.suggested_target ?? "?"} <Text span size="xs" c="dimmed">({c.open_findings} open vulnerabilities)</Text></Text>
                  {c.manual_only ? <Badge color="gray" variant="light">Guided manual update (premium)</Badge> : (
                    <Button size="xs" variant="light" disabled={!c.suggested_target} loading={propose.isPending} onClick={() => propose.mutate({ kind: c.kind, slug: c.slug, root: c.root, target_version: c.suggested_target })}>Propose update</Button>
                  )}
                </Group>
              ))}
            </Stack>
          )}
          <Group align="flex-end" gap="xs">
            <Select label="Other change" placeholder="Choose" value={kind} onChange={setKind} w={220} data={[
              { value: "component_disable", label: "Disable a plugin/theme" }, { value: "component_remove", label: "Remove a plugin/theme" },
              { value: "file_quarantine", label: "Quarantine files" }, { value: "folder_quarantine", label: "Quarantine a folder" }]} />
            {kind === "file_quarantine" ? <Textarea label="Paths (one per line)" value={field} onChange={(e) => setField(e.currentTarget.value)} style={{ flex: 1 }} autosize minRows={1} />
              : <TextInput label={kind === "folder_quarantine" ? "Folder" : "plugin:slug or theme:slug"} value={field} onChange={(e) => setField(e.currentTarget.value)} style={{ flex: 1 }} />}
            <Button size="sm" disabled={!kind || !field.trim()} loading={propose.isPending} onClick={submitOther}>Propose</Button>
          </Group>
          {d.items.map((op) => (
            <Card key={op.id} p="xs" withBorder shadow="none">
              <Group justify="space-between" wrap="nowrap" align="flex-start">
                <Box miw={0}>
                  <Group gap="xs"><Text size="sm" fw={600}>{op.reference}</Text><OpStatus op={op} /><RiskBadge risk={op.risk} /></Group>
                  <Text size="sm">{op.proposal?.expected_outcome}</Text>
                  {op.status_detail && <Text size="xs" c="dimmed">{op.status_detail}</Text>}
                </Box>
                <Group gap="xs" wrap="nowrap">
                  {op.status === "approved" && <Button size="xs" loading={execute.isPending} onClick={() => window.confirm(`Execute ${op.reference} on ${op.website?.hostname} now?`) && execute.mutate(op.id)}>Execute</Button>}
                  {op.can_roll_back && <Button size="xs" variant="light" color="threat" loading={rollback.isPending} onClick={() => window.confirm(`Roll back ${op.reference}?`) && rollback.mutate(op.id)}>Roll back</Button>}
                </Group>
              </Group>
            </Card>
          ))}
        </Stack>
      )}
    </Section>
  );
}

export function OperationsCentreTable() {
  const q = useQuery({ queryKey: ["ops-remediation-operations"], queryFn: () => api.get<{ items: Operation[]; counts: Record<string, number> }>("/ops/remediation/operations") });
  const c = q.data?.counts ?? {};
  return (
    <Section title="Controlled changes" description={`${c.awaiting_approval ?? 0} awaiting approval · ${c.approved ?? 0} approved · ${c.running ?? 0} running · ${c.awaiting_db_upgrade ?? 0} awaiting database upgrade · ${c.needs_attention ?? 0} need attention`}>
      <DataTable<Operation>
        rows={q.data?.items}
        loading={q.isLoading}
        error={q.error}
        rowKey={(r) => r.id}
        empty={<EmptyState title="No controlled changes yet" />}
        columns={[
          { key: "ref", header: "Change", render: (r) => <Box><Text size="sm" fw={600}>{r.reference}</Text><Text size="xs" c="dimmed">{r.operation}</Text></Box> },
          { key: "site", header: "Website", render: (r) => <Box><Text size="sm">{r.website?.hostname}</Text><Text size="xs" c="dimmed">{r.organisation}</Text></Box> },
          { key: "req", header: "Request", render: (r) => r.ticket_id ? <Anchor component={Link} to={`/ops/service-desk/${r.ticket_id}`} size="sm">Open</Anchor> : "—", visibleFrom: "sm" },
          { key: "status", header: "Status", render: (r) => <OpStatus op={r} /> },
          { key: "who", header: "Proposed / approved", render: (r) => <Text size="sm">{r.requested_by ?? "—"} / {r.approved_by ?? "—"}</Text>, visibleFrom: "lg" },
          { key: "upd", header: "Requested", render: (r) => <Text size="sm">{fmtRelative(r.requested_at)}</Text>, visibleFrom: "md" },
        ]}
      />
    </Section>
  );
}

/** Read-only remediation history for auditors (Admin portal): every controlled change and its outcome. */
export function RemediationHistoryPage() {
  return (
    <>
      <PageHeader title="Remediation history" description="Every controlled change across organisations: who proposed and approved it, what happened, and how it was verified. Read-only." />
      <OperationsCentreTable />
    </>
  );
}
