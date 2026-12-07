/**
 * Remediation Approval Centre (customer): every change Trust Data proposes for your websites, approved one by one
 * for its exact contents, with backup evidence, the rollback plan, real progress events, verification and history.
 */
import { Alert, Anchor, Badge, Box, Button, Card, Checkbox, Group, List, Modal, SegmentedControl, Select, SimpleGrid, Stack, Text, TextInput, Textarea, Timeline } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { IconAlertTriangle, IconCircleCheck, IconClockHour4, IconDatabase, IconRotate2, IconShieldCheck } from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, downloadUrl, errorMessage } from "../../api/client";
import { useCan, useTenantId } from "../../api/auth";
import { fmtDateTime, fmtRelative } from "../../components/format";
import { DataTable, EmptyState, ErrorState, KeyValue, LoadingBlock, PageHeader, Section, StatCard } from "../../components/ui";

export interface Backup {
  id: string; method: string; level: string; level_label: string; sufficient: boolean; fresh: boolean; self_attested: boolean;
  backup_at: string | null; backup_type: string | null; location: string | null; size_bytes: number | null; detail: string | null; created_at: string;
}
export interface Check { key: string; label: string; ok: boolean | null; detail: string; blocking: boolean }
export interface OpEvent { at: string; step: string; status: string; detail: string | null }
export interface Operation {
  id: string; reference: string; kind: string; operation: string; risk: string; status: string; status_label: string; status_detail: string | null;
  website: { id: string; name: string; hostname: string } | null; organisation: string | null; component: { name?: string; slug?: string; folder?: string; product?: string };
  from_version: string | null; target_version: string | null; severity: string | null; file_count: number; requested_by: string | null; requested_at: string;
  approved_by: string | null; approved_at: string | null; approval_expires_at: string | null; completed_at: string | null; ticket_id: string | null;
  db_upgrade: string; outcome: string | null;
  proposal?: {
    findings: { id: string; title: string; cve: string | null; severity: string | null; cvss: number | null; confidence: string; classification: string }[];
    files: string[]; expected_outcome: string; risks: string[]; rollback_plan: string[]; checks: Check[]; source: string | null; integrity: string | null;
    confirmation: { hostname: boolean; phrase: string | null }; policy: { label: string; backup: boolean; approval: boolean };
  };
  proposal_hash?: string; backup?: Backup | null; current_backup?: Backup | null; events?: OpEvent[];
  verification?: { outcome?: string; at?: string; checks?: { label: string; ok: boolean; detail: string }[] };
  rollback?: { ok?: boolean; detail?: string; error?: string; recovery_steps?: string[]; post_checks?: { label: string; ok: boolean; detail: string }[]; attention?: boolean };
  attention?: boolean;
  after?: { previous_location?: string; not_carried_over?: string[]; preserved?: string[] };
  can_roll_back?: boolean; rollback_unavailable_reason?: string | null; can_approve?: boolean; decision_note?: string | null; decided_by?: string | null;
  executed_by?: string | null; started_at?: string | null;
}

const onError = (e: unknown) => notifications.show({ color: "threat", title: "Action failed", message: errorMessage(e) });

const STATUS_COLOR: Record<string, string> = {
  pending_approval: "amber", info_requested: "amber", approved: "cyber", executing: "cyber", verifying: "cyber", rolling_back: "cyber",
  awaiting_db_upgrade: "amber", resolved: "secure", partially_resolved: "amber", still_vulnerable: "threat", threat_reappeared: "threat",
  verification_failed: "threat", interrupted: "threat", rolled_back: "gray", rollback_failed: "threat", failed: "threat", rejected: "gray", cancelled: "gray", expired: "gray",
};

export function OpStatus({ op }: { op: Pick<Operation, "status" | "status_label"> }) {
  return <Badge color={STATUS_COLOR[op.status] ?? "gray"} variant="light">{op.status_label}</Badge>;
}

export function RiskBadge({ risk }: { risk: string }) {
  return <Badge color={risk === "critical" ? "threat" : risk === "high" ? "orange" : "amber"} variant="outline">{risk} risk</Badge>;
}

function target(op: Operation) {
  if (op.kind.endsWith("_update")) return `${op.component.name ?? op.component.slug} ${op.from_version ?? "?"} → ${op.target_version}`;
  if (op.component.slug) return op.component.name ?? op.component.slug;
  if (op.component.folder) return op.component.folder;
  return `${op.file_count} file(s)`;
}

export function RemediationApprovalsPage() {
  const tid = useTenantId();
  const [status, setStatus] = useState("open");
  const [component, setComponent] = useState("");
  const [severity, setSeverity] = useState<string | null>(null);
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const params: Record<string, string> = {};
  if (status !== "all") params.status = status;
  if (component.trim()) params.component = component.trim();
  if (severity) params.severity = severity;
  if (from) params.date_from = new Date(from).toISOString();
  if (to) params.date_to = new Date(`${to}T23:59:59`).toISOString();
  const q = useQuery({ queryKey: ["remediation-ops", tid, params], queryFn: () => api.get<{ items: Operation[]; counts: Record<string, number>; can_approve: boolean }>(`/tenants/${tid}/remediation/operations`, params) });
  const c = q.data?.counts ?? {};
  return (
    <>
      <PageHeader title="Remediation approvals" description="Changes Trust Data proposes for your websites. Nothing is changed until an owner, administrator or security lead approves that exact change; you can roll any change back."
        actions={<Button component="a" variant="default" size="xs" href={downloadUrl(`/tenants/${tid}/remediation/operations/export.csv`, params)}>Export history (CSV)</Button>} />
      <SimpleGrid cols={{ base: 2, md: 4 }} mb="md">
        <StatCard label="Pending approvals" value={c.awaiting_approval ?? 0} icon={IconClockHour4} tone="amber" loading={q.isLoading} />
        <StatCard label="Approved" value={c.approved ?? 0} icon={IconShieldCheck} loading={q.isLoading} />
        <StatCard label="In progress" value={c.running ?? 0} icon={IconRotate2} loading={q.isLoading} />
        <StatCard label="Successful" value={c.resolved ?? 0} icon={IconCircleCheck} tone="secure" loading={q.isLoading} />
        <StatCard label="Failed" value={c.failed ?? 0} icon={IconAlertTriangle} tone="threat" loading={q.isLoading} />
        <StatCard label="Database upgrades pending" value={c.awaiting_db_upgrade ?? 0} icon={IconDatabase} tone="amber" loading={q.isLoading} />
        <StatCard label="Rollbacks" value={c.rollbacks ?? 0} icon={IconRotate2} loading={q.isLoading} />
        <StatCard label="Websites needing attention" value={c.websites_attention ?? 0} icon={IconAlertTriangle} tone="threat" loading={q.isLoading} context={c.needs_attention ? `${c.needs_attention} change(s)` : undefined} />
      </SimpleGrid>
      <Card>
        <Group justify="space-between" mb="sm" align="flex-end">
          <Group gap="xs" align="flex-end">
            <TextInput size="xs" label="Component" placeholder="e.g. elementor" value={component} onChange={(e) => setComponent(e.currentTarget.value)} w={150} />
            <Select size="xs" label="Severity" clearable value={severity} onChange={setSeverity} w={120} data={["critical", "high", "medium", "low"]} />
            <TextInput size="xs" type="date" label="From" value={from} onChange={(e) => setFrom(e.currentTarget.value)} />
            <TextInput size="xs" type="date" label="To" value={to} onChange={(e) => setTo(e.currentTarget.value)} />
          </Group>
          <SegmentedControl size="xs" value={status} onChange={setStatus} aria-label="Status filter"
            data={[{ value: "open", label: "Awaiting" }, { value: "approved", label: "Approved" }, { value: "resolved", label: "Resolved" }, { value: "attention", label: "Attention" }, { value: "rolled_back", label: "Rolled back" }, { value: "all", label: "All" }]} />
        </Group>
        <DataTable<Operation>
          rows={q.data?.items}
          loading={q.isLoading}
          error={q.error}
          rowKey={(r) => r.id}
          empty={<EmptyState title="No changes here" description="When Trust Data proposes a change to one of your websites, it appears here for approval." />}
          columns={[
            { key: "ref", header: "Change", render: (r) => <Box><Anchor component={Link} to={`/app/${tid}/remediation/${r.id}`} size="sm" fw={600}>{r.reference}</Anchor><Text size="xs" c="dimmed">{r.operation}</Text></Box> },
            { key: "site", header: "Website", render: (r) => <Text size="sm">{r.website?.hostname}</Text>, visibleFrom: "sm" },
            { key: "target", header: "Target", render: (r) => <Text size="sm">{target(r)}</Text> },
            { key: "risk", header: "Risk", render: (r) => <RiskBadge risk={r.risk} />, visibleFrom: "md" },
            { key: "status", header: "Status", render: (r) => <OpStatus op={r} /> },
            { key: "when", header: "Requested", render: (r) => <Text size="sm">{fmtRelative(r.requested_at)}</Text>, visibleFrom: "lg" },
          ]}
        />
      </Card>
    </>
  );
}

function ChecksList({ checks }: { checks: Check[] }) {
  return (
    <Stack gap={4}>
      {checks.map((c) => (
        <Group key={c.key} gap="xs" wrap="nowrap" align="flex-start">
          <Badge size="sm" variant="light" color={c.ok === true ? "secure" : c.ok === false ? (c.blocking ? "threat" : "amber") : "gray"} miw={70}>{c.ok === true ? "pass" : c.ok === false ? (c.blocking ? "fail" : "warning") : "info"}</Badge>
          <Text size="sm"><b>{c.label}:</b> {c.detail}</Text>
        </Group>
      ))}
    </Stack>
  );
}

function BackupCard({ b, title }: { b: Backup | null | undefined; title: string }) {
  if (!b) return <Alert color="amber" variant="light" title={title}>No sufficient backup evidence on file.</Alert>;
  return (
    <Alert color={b.sufficient && b.fresh ? "secure" : "amber"} variant="light" title={`${title}: ${b.level_label}`}>
      <Text size="sm">{b.detail}</Text>
      <Text size="xs" c="dimmed">{b.backup_at ? `Backup dated ${fmtDateTime(b.backup_at)}` : "No backup date"}{b.backup_type ? ` · ${b.backup_type}` : ""}{b.location ? ` · ${b.location}` : ""} · recorded {fmtRelative(b.created_at)}{b.fresh ? "" : " · too old to authorise a change"}</Text>
    </Alert>
  );
}

function BackupConfirm({ websiteId, onDone }: { websiteId: string; onDone: () => void }) {
  const tid = useTenantId();
  const [open, setOpen] = useState(false);
  const [f, setF] = useState({ backup_at: "", backup_type: "", location: "", statement: "", restore_tested: false, confirm: false });
  const m = useMutation({ mutationFn: () => api.post(`/tenants/${tid}/remediation/backups`, { ...f, website_id: websiteId, backup_at: new Date(f.backup_at).toISOString() }),
    onSuccess: () => { setOpen(false); onDone(); notifications.show({ color: "secure", title: "Backup confirmation recorded", message: "Recorded as self-attested." }); }, onError });
  return (
    <>
      <Button size="xs" variant="light" leftSection={<IconDatabase size={14} />} onClick={() => setOpen(true)}>Confirm a backup</Button>
      <Modal opened={open} onClose={() => setOpen(false)} title="Confirm a backup of this website">
        <Stack>
          <Text size="sm" c="dimmed">Your confirmation is recorded as self-attested: CyberWatch cannot inspect your backup.</Text>
          <TextInput type="datetime-local" label="When was the backup made?" value={f.backup_at} onChange={(e) => setF({ ...f, backup_at: e.currentTarget.value })} required />
          <TextInput label="Type" placeholder="Full backup (files and database)" value={f.backup_type} onChange={(e) => setF({ ...f, backup_type: e.currentTarget.value })} required />
          <TextInput label="Where is it kept?" placeholder="cPanel > Backup, or my computer" value={f.location} onChange={(e) => setF({ ...f, location: e.currentTarget.value })} required />
          <Textarea label="Statement" placeholder="I made a full backup of the website files and database." value={f.statement} onChange={(e) => setF({ ...f, statement: e.currentTarget.value })} required />
          <Checkbox label="I have tested restoring this backup" checked={f.restore_tested} onChange={(e) => setF({ ...f, restore_tested: e.currentTarget.checked })} />
          <Checkbox label="I confirm this statement is true" checked={f.confirm} onChange={(e) => setF({ ...f, confirm: e.currentTarget.checked })} />
          <Button loading={m.isPending} disabled={!f.confirm || !f.backup_at} onClick={() => m.mutate()}>Record confirmation</Button>
        </Stack>
      </Modal>
    </>
  );
}

function ApprovePanel({ op, onDone }: { op: Operation; onDone: () => void }) {
  const tid = useTenantId();
  const [host, setHost] = useState("");
  const [phrase, setPhrase] = useState("");
  const [ack, setAck] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const [note, setNote] = useState("");
  const base = `/tenants/${tid}/remediation/operations/${op.id}`;
  const approve = useMutation({ mutationFn: () => api.post(`${base}/approve`, { confirm, backup_acknowledged: ack, typed_hostname: host || null, phrase: phrase || null, note: note || null }),
    onSuccess: () => { onDone(); notifications.show({ color: "secure", title: "Approved", message: "Only this exact change may now be made." }); }, onError });
  const decide = useMutation({ mutationFn: (decision: string) => api.post(`${base}/decision`, { decision, note: note || null }), onSuccess: onDone, onError });
  const needHost = op.proposal?.confirmation.hostname;
  const needPhrase = op.proposal?.confirmation.phrase;
  return (
    <Stack gap="xs">
      <Checkbox label="I have reviewed the backup evidence above and accept it for this change" checked={ack} onChange={(e) => setAck(e.currentTarget.checked)} />
      <Checkbox label={`I approve exactly this change (${op.reference}) to ${op.website?.hostname}`} checked={confirm} onChange={(e) => setConfirm(e.currentTarget.checked)} />
      {needHost && <TextInput label={`High-risk change: type the website name (${op.website?.hostname}) to approve`} value={host} onChange={(e) => setHost(e.currentTarget.value)} />}
      {needPhrase && <TextInput label={`Permanent deletion: type "${needPhrase}"`} value={phrase} onChange={(e) => setPhrase(e.currentTarget.value)} />}
      <Textarea label="Note (required to reject or ask for information)" value={note} onChange={(e) => setNote(e.currentTarget.value)} />
      <Group gap="xs">
        <Button color="secure" loading={approve.isPending} disabled={!ack || !confirm} onClick={() => approve.mutate()}>Approve</Button>
        <Button variant="light" color="amber" loading={decide.isPending} onClick={() => decide.mutate("request_info")}>Request more information</Button>
        <Button variant="light" color="threat" loading={decide.isPending} onClick={() => decide.mutate("reject")}>Reject</Button>
      </Group>
    </Stack>
  );
}

export function RemediationOperationPage() {
  const tid = useTenantId();
  const { opId } = useParams();
  const can = useCan();
  const qc = useQueryClient();
  const base = `/tenants/${tid}/remediation/operations/${opId}`;
  const q = useQuery({ queryKey: ["remediation-op", tid, opId], queryFn: () => api.get<Operation>(base),
    refetchInterval: (query) => (["executing", "verifying", "rolling_back"].includes(query.state.data?.status ?? "") ? 10_000 : false) });
  const refresh = () => { q.refetch(); qc.invalidateQueries({ queryKey: ["remediation-ops", tid] }); };
  const cancel = useMutation({ mutationFn: () => api.post(`${base}/decision`, { decision: "cancel" }), onSuccess: refresh, onError });
  const dbDone = useMutation({ mutationFn: () => api.post(`${base}/db-upgrade-done`, {}), onSuccess: refresh, onError });
  const rollback = useMutation({ mutationFn: () => api.post<Operation>(`${base}/rollback`, {}), onSuccess: (r) => { refresh(); notifications.show({ color: r.status === "rolled_back" ? "secure" : "threat", title: r.status_label, message: r.status_detail ?? "" }); }, onError });
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  const op = q.data;
  if (!op) return <LoadingBlock />;
  const p = op.proposal;
  const approver = can("remediation:approve");
  return (
    <>
      <PageHeader title={`${op.reference}: ${op.operation}`} description={`${op.website?.name} (${op.website?.hostname})`}
        actions={<Group gap="xs"><RiskBadge risk={op.risk} /><OpStatus op={op} /></Group>} />
      <Stack>
        {op.status_detail && <Alert color={STATUS_COLOR[op.status] ?? "gray"} variant="light">{op.status_detail}</Alert>}
        {op.status === "awaiting_db_upgrade" && approver && (
          <Alert color="amber" icon={<IconDatabase size={18} />} title="FILES INSTALLED – AWAITING WORDPRESS DATABASE UPGRADE">
            <Text size="sm" mb="xs">Open WordPress admin and run the database update WordPress or the plugin asks for. CyberWatch never changes your database. Then confirm here; the verification scan follows.</Text>
            <Button size="xs" loading={dbDone.isPending} onClick={() => window.confirm("Confirm the database update has been completed in WordPress?") && dbDone.mutate()}>The database update is done</Button>
          </Alert>
        )}
        <Section title="1. Security finding">
          <KeyValue items={[
            ["Organisation", op.organisation ?? "—"], ["Website", op.website?.hostname ?? "—"],
            ["Severity", op.severity ?? "—"], ["Requested by", `${op.requested_by ?? "—"} · ${fmtDateTime(op.requested_at)}`],
          ]} />
          {p?.findings.length ? (
            <List size="sm" spacing={4} mt="xs">{p.findings.map((f) => <List.Item key={f.id}><b>{f.title}</b> {f.cve ? `(${f.cve})` : ""}</List.Item>)}</List>
          ) : <Text size="sm" c="dimmed" mt="xs">Not linked to a vulnerability finding (clean-up or hardening work).</Text>}
        </Section>
        <Section title="2. Threat explanation">
          {p?.findings.length ? (
            <Stack gap={4}>
              {p.findings.map((f) => <Text key={f.id} size="sm">{f.title}: severity {f.severity ?? "unrated"}{f.cvss ? ` (CVSS ${f.cvss})` : ""}, confidence {f.confidence}, {f.classification}.</Text>)}
              <Anchor component={Link} to={`/app/${tid}/websites/${op.website?.id}/profile`} size="sm">Full technical and executive explanation on the website's security profile</Anchor>
            </Stack>
          ) : <Text size="sm">{op.status_detail ?? p?.expected_outcome}</Text>}
        </Section>
        <Section title="3. Proposed remediation">
          <KeyValue items={[
            ["Operation", op.operation], ["Target", target(op)],
            ["Package source", p?.source ?? "—"], ["Integrity", p?.integrity === "checksums_verified" ? "Every file checked against wordpress.org's published checksums" : p?.integrity === "transport_only" ? "Transport only (no published checksums)" : "—"],
            ["Expected outcome", p?.expected_outcome ?? "—"],
            ["Change fingerprint", <Text key="h" size="xs" className="cw-mono">{op.proposal_hash?.slice(0, 16)}…</Text>],
          ]} />
          <Text size="sm" fw={600} mt="xs">Risks</Text>
          <List size="sm" spacing={2}>{p?.risks.map((r) => <List.Item key={r}>{r}</List.Item>)}</List>
        </Section>
        <Section title="4. Compatibility assessment">{p ? <ChecksList checks={p.checks} /> : null}</Section>
        <Section title="5. Backup verification" actions={approver && op.website ? <BackupConfirm websiteId={op.website.id} onDone={refresh} /> : undefined}>
          <Stack gap="xs">
            {op.backup && <BackupCard b={op.backup} title="Bound to the approval" />}
            {!op.backup && <BackupCard b={op.current_backup} title="Current evidence" />}
            <Text size="xs" c="dimmed">Required for this kind of change: {p?.policy.backup ? "recent backup evidence and approval" : "approval"}. There is no override.</Text>
          </Stack>
        </Section>
        <Section title="6. Approval history">
          <Stack gap="xs">
            {(op.events ?? []).filter((e) => ["proposed", "approved", "reject", "request_info", "cancel", "material_change", "approval_expired"].includes(e.step)).map((e, i) => (
              <Text key={i} size="sm"><b>{e.step.replace(/_/g, " ")}</b> · {fmtDateTime(e.at)}{e.detail ? ` · ${e.detail}` : ""}</Text>
            ))}
            {op.approval_expires_at && op.status === "approved" && <Text size="xs" c="dimmed">Approval valid until {fmtDateTime(op.approval_expires_at)}.</Text>}
            {["pending_approval", "info_requested"].includes(op.status) && op.can_approve ? <ApprovePanel op={op} onDone={refresh} /> : (
              <>
                {!op.approved_by && !op.decided_by && <Text size="sm" c="dimmed">{approver ? "You proposed this change or it is not awaiting approval." : "Only owners, administrators and security leads approve changes."}</Text>}
                {approver && ["pending_approval", "info_requested", "approved"].includes(op.status) && <Button size="xs" variant="default" w="fit-content" loading={cancel.isPending} onClick={() => window.confirm("Cancel this change?") && cancel.mutate()}>Cancel change</Button>}
              </>
            )}
          </Stack>
        </Section>
        <Section title="7. Execution progress" description="Only steps that actually happened are shown.">
          {op.events?.length ? (
            <Timeline bulletSize={14} lineWidth={2} active={op.events.length}>
              {op.events.map((e, i) => (
                <Timeline.Item key={i} color={e.status === "failed" ? "threat" : e.status === "warning" || e.status === "waiting" ? "amber" : "secure"} title={<Text size="sm" fw={600}>{e.step.replace(/_/g, " ")} <Text span size="xs" c="dimmed">{e.status}</Text></Text>}>
                  {e.detail && <Text size="xs">{e.detail}</Text>}
                  <Text size="xs" c="dimmed">{fmtDateTime(e.at)}</Text>
                </Timeline.Item>
              ))}
            </Timeline>
          ) : <Text size="sm" c="dimmed">Nothing has happened yet.</Text>}
        </Section>
        <Section title="8. Affected files and components">
          <KeyValue items={[
            ["Component", op.component.name ?? op.component.slug ?? op.component.folder ?? "—"],
            ["Versions", op.target_version ? `${op.from_version ?? "?"} → ${op.target_version}` : op.from_version ?? "—"],
            ["Files", p?.files.length ? <Text key="f" size="xs" className="cw-mono">{p.files.slice(0, 20).join(", ")}{p.files.length > 20 ? ` … (${p.files.length})` : ""}</Text> : "—"],
            ["Previous copy", op.after?.previous_location ?? "—"],
            ["Site files kept", op.after?.preserved?.length ? op.after.preserved.join(", ") : "—"],
            ["Not carried over", op.after?.not_carried_over?.length ? op.after.not_carried_over.join(", ") : "—"],
          ]} />
        </Section>
        <Section title="9. Verification results">
          <Stack gap="xs">
            {op.verification?.checks?.length ? op.verification.checks.map((c) => (
              <Group key={c.label} gap="xs"><Badge size="sm" variant="light" color={c.ok ? "secure" : "threat"}>{c.ok ? "pass" : "fail"}</Badge><Text size="sm"><b>{c.label}:</b> {c.detail}</Text></Group>
            )) : <Text size="sm" c="dimmed">Verified after the next scan once the change is made.</Text>}
          </Stack>
        </Section>
        <Section title="10. Rollback information" actions={approver && op.can_roll_back ? (
          <Button size="xs" color="threat" variant="light" leftSection={<IconRotate2 size={14} />} loading={rollback.isPending} onClick={() => window.confirm(`Roll back ${op.reference} on ${op.website?.hostname}? The previous state is restored and checked file by file.`) && rollback.mutate()}>Roll back</Button>
        ) : undefined}>
          <Stack gap="xs">
            <List size="sm" spacing={2}>{p?.rollback_plan.map((r) => <List.Item key={r}>{r}</List.Item>)}</List>
            {op.rollback?.detail && <Alert color="secure" variant="light" icon={<IconShieldCheck size={18} />}>{op.rollback.detail}</Alert>}
            {op.rollback?.post_checks?.map((c) => (
              <Group key={c.label} gap="xs"><Badge size="sm" variant="light" color={c.ok ? "secure" : "threat"}>{c.ok ? "pass" : "fail"}</Badge><Text size="sm"><b>After rollback, {c.label.toLowerCase()}:</b> {c.detail}</Text></Group>
            ))}
            {op.rollback?.recovery_steps && (
              <Alert color="threat" title="Recovery steps">
                <List size="sm">{op.rollback.recovery_steps.map((s) => <List.Item key={s}>{s}</List.Item>)}</List>
              </Alert>
            )}
            {!op.can_roll_back && op.rollback_unavailable_reason && <Text size="xs" c="dimmed">Rollback: {op.rollback_unavailable_reason}</Text>}
          </Stack>
        </Section>
      </Stack>
    </>
  );
}
