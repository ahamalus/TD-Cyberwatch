/**
 * Investigation Centre (customer): every finding on one timeline, leads (findings CyberWatch linked together, with
 * the reasons and a likely explanation), indicators shared between the organisation's websites, and cases.
 */
import { Alert, Anchor, Badge, Box, Button, Card, Group, List, Select, Stack, Tabs, Text, Textarea } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useCan, useTenantId } from "../../api/auth";
import { api, errorMessage } from "../../api/client";
import type { Page, Website } from "../../api/types";
import { fmtDateTime, fmtRelative, humanize } from "../../components/format";
import { InvestigationResultView } from "../../components/investigation";
import { SeverityBadge } from "../../components/status";
import { DataTable, EmptyState, ErrorState, LoadingBlock, PageHeader, Section } from "../../components/ui";

interface Event {
  id: string;
  kind: string;
  at: string;
  website: string | null;
  severity: string;
  title: string;
  detail?: string;
  status: string | null;
}

interface Lead {
  key: string;
  title: string;
  hypothesis: { kind: string; confidence: string; title: string; detail: string };
  severity: string;
  first_at: string;
  last_at: string;
  websites: string[];
  reasons: string[];
  members: Event[];
  case: { id: string; reference: string; status: string } | null;
}

interface Indicator { type: string; value: string; websites: string[]; events: number; first: string; last: string }

interface CaseRow {
  id: string;
  reference: string;
  title: string;
  status: string;
  website: string | null;
  hypothesis: Lead["hypothesis"] | null;
  members: number;
  updated_at: string;
}

const KIND_LABEL: Record<string, string> = {
  incident: "Incident", file_change: "File change", code_risk: "Risky code", persistence: "Way back in",
  vulnerability: "Vulnerability", remediation: "Fix", investigation: "Investigation", attestation: "Confirmation",
};
const CONF_COLOR: Record<string, string> = { high: "threat", medium: "amber", low: "gray" };
const onError = (e: unknown) => notifications.show({ color: "threat", title: "Action failed", message: errorMessage(e) });

function KindBadge({ kind }: { kind: string }) {
  return <Badge size="xs" variant="light" color="gray" styles={{ root: { textTransform: "none", flexShrink: 0 } }}>{KIND_LABEL[kind] ?? humanize(kind)}</Badge>;
}

function EventLine({ e }: { e: Event }) {
  return (
    <Group gap={6} wrap="nowrap" align="flex-start">
      <Text size="xs" c="dimmed" w={130} style={{ flexShrink: 0 }}>{fmtDateTime(e.at)}</Text>
      <KindBadge kind={e.kind} />
      <Box miw={0}><Text size="sm" style={{ wordBreak: "break-word" }}>{e.title}</Text>{e.website && <Text size="xs" c="dimmed">{e.website}{e.status ? ` · ${humanize(e.status)}` : ""}</Text>}</Box>
    </Group>
  );
}

export function InvestigationCentrePage() {
  const tid = useTenantId();
  const [tab, setTab] = useState<string | null>("leads");
  const [website, setWebsite] = useState<string | null>(null);
  const sites = useQuery({ queryKey: ["website-options", tid], queryFn: () => api.get<Page<Website>>(`/tenants/${tid}/websites`, { page_size: 200 }), select: (d) => d.items.map((w) => ({ value: w.id, label: w.name })) });
  return (
    <>
      <PageHeader title="Investigation Centre" description="All findings in one place, linked together where they belong, so you can see what happened and work it as a case."
        crumbs={[{ label: "Overview", to: `/app/${tid}/overview` }, { label: "Investigations" }]}
        actions={<Select placeholder="All websites" clearable data={sites.data ?? []} value={website} onChange={setWebsite} w={240} aria-label="Website" />} />
      <Tabs value={tab} onChange={setTab} keepMounted={false}>
        <Tabs.List mb="md" style={{ overflowX: "auto", flexWrap: "nowrap" }}>
          <Tabs.Tab value="leads">Leads</Tabs.Tab>
          <Tabs.Tab value="timeline">Timeline</Tabs.Tab>
          <Tabs.Tab value="cases">Cases</Tabs.Tab>
          <Tabs.Tab value="indicators">Shared indicators</Tabs.Tab>
        </Tabs.List>
        <Tabs.Panel value="leads"><Leads website={website} /></Tabs.Panel>
        <Tabs.Panel value="timeline"><Timeline website={website} /></Tabs.Panel>
        <Tabs.Panel value="cases"><Cases /></Tabs.Panel>
        <Tabs.Panel value="indicators"><Indicators /></Tabs.Panel>
      </Tabs>
    </>
  );
}

function Leads({ website }: { website: string | null }) {
  const tid = useTenantId();
  const can = useCan();
  const navigate = useNavigate();
  const q = useQuery({ queryKey: ["leads", tid, website], queryFn: () => api.get<{ items: Lead[] }>(`/tenants/${tid}/investigation-centre/leads`, website ? { website_id: website } : {}) });
  const open = useMutation({
    mutationFn: (key: string) => api.post<{ id: string }>(`/tenants/${tid}/investigation-centre/cases`, { lead_key: key }),
    onSuccess: (c) => navigate(`/app/${tid}/investigations/cases/${c.id}`),
    onError,
  });
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  if (!q.data) return <LoadingBlock rows={4} />;
  if (!q.data.items.length) return <Card><EmptyState title="No linked findings" description="Leads appear when two or more findings share a file, an address or file content, sit in a vulnerable plugin, or happen close together." /></Card>;
  return (
    <Stack gap="sm">
      {q.data.items.map((g) => (
        <Card key={g.key}>
          <Group justify="space-between" wrap="nowrap" align="flex-start">
            <Box miw={0}>
              <Group gap={6}><SeverityBadge severity={g.severity} /><Badge size="xs" color={CONF_COLOR[g.hypothesis.confidence]} variant="light">{g.hypothesis.confidence} confidence</Badge></Group>
              <Text fw={650} mt={4}>{g.title}</Text>
              <Text size="sm">{g.hypothesis.detail}</Text>
              <Text size="xs" c="dimmed" mt={4}>{g.members.length} findings · {g.websites.join(", ")} · {fmtDateTime(g.first_at)} to {fmtDateTime(g.last_at)}</Text>
            </Box>
            {g.case ? <Button size="xs" variant="light" component={Link} to={`/app/${tid}/investigations/cases/${g.case.id}`}>{g.case.reference}</Button>
              : can("incidents:manage") && <Button size="xs" loading={open.isPending && open.variables === g.key} onClick={() => open.mutate(g.key)}>Open case</Button>}
          </Group>
          <Text size="xs" fw={650} c="dimmed" tt="uppercase" mt="sm">Why these are linked</Text>
          <List size="xs">{g.reasons.map((r) => <List.Item key={r}>{r}</List.Item>)}</List>
          <Stack gap={4} mt="sm">{g.members.map((m) => <EventLine key={m.id} e={m} />)}</Stack>
        </Card>
      ))}
    </Stack>
  );
}

function Timeline({ website }: { website: string | null }) {
  const tid = useTenantId();
  const [kind, setKind] = useState<string | null>(null);
  const q = useQuery({ queryKey: ["timeline", tid, website, kind], queryFn: () => api.get<{ items: Event[] }>(`/tenants/${tid}/investigation-centre/timeline`, { ...(website ? { website_id: website } : {}), ...(kind ? { kind } : {}) }) });
  return (
    <Card>
      <Select mb="md" w={220} placeholder="All kinds" clearable aria-label="Kind of finding" value={kind} onChange={setKind} data={Object.entries(KIND_LABEL).map(([value, label]) => ({ value, label }))} />
      {q.error ? <ErrorState error={q.error} /> : !q.data ? <LoadingBlock rows={6} /> : q.data.items.length === 0 ? <EmptyState title="Nothing in the last 90 days" /> : (
        <Stack gap={6}>{q.data.items.map((e) => <EventLine key={e.id} e={e} />)}</Stack>
      )}
    </Card>
  );
}

function Cases() {
  const tid = useTenantId();
  const [status, setStatus] = useState<string | null>("open");
  const q = useQuery({ queryKey: ["cases", tid, status], queryFn: () => api.get<{ items: CaseRow[] }>(`/tenants/${tid}/investigation-centre/cases`, status ? { status } : {}) });
  return (
    <Card>
      <Select mb="md" w={180} aria-label="Case status" value={status} onChange={setStatus} clearable placeholder="All" data={[{ value: "open", label: "Open" }, { value: "closed", label: "Closed" }]} />
      <DataTable<CaseRow>
        rows={q.data?.items}
        loading={q.isLoading}
        error={q.error}
        rowKey={(c) => c.id}
        empty={<EmptyState title="No cases" description="Open a case from a lead to investigate related findings together." />}
        columns={[
          { key: "ref", header: "Case", render: (c) => <Anchor component={Link} to={`/app/${tid}/investigations/cases/${c.id}`} size="sm">{c.reference}</Anchor> },
          { key: "title", header: "Title", render: (c) => <Box><Text size="sm">{c.title}</Text>{c.website && <Text size="xs" c="dimmed">{c.website}</Text>}</Box> },
          { key: "n", header: "Findings", render: (c) => <Text size="sm">{c.members}</Text>, visibleFrom: "sm" },
          { key: "status", header: "Status", render: (c) => <Badge size="sm" color={c.status === "open" ? "amber" : "gray"} variant="light">{humanize(c.status)}</Badge> },
          { key: "upd", header: "Updated", render: (c) => <Text size="sm">{fmtRelative(c.updated_at)}</Text>, visibleFrom: "md" },
        ]}
      />
    </Card>
  );
}

function Indicators() {
  const tid = useTenantId();
  const q = useQuery({ queryKey: ["indicators", tid], queryFn: () => api.get<{ items: Indicator[] }>(`/tenants/${tid}/investigation-centre/indicators`) });
  return (
    <Card>
      <Text size="sm" c="dimmed" mb="md">Attacker addresses, malicious file contents and file names found on more than one of your websites: often one campaign, or one compromised hosting account reaching several sites.</Text>
      <DataTable<Indicator>
        rows={q.data?.items}
        loading={q.isLoading}
        error={q.error}
        rowKey={(i) => `${i.type}:${i.value}`}
        empty={<EmptyState title="Nothing shared between websites" />}
        columns={[
          { key: "type", header: "Type", render: (i) => <Text size="sm">{humanize(i.type)}</Text> },
          { key: "value", header: "Value", render: (i) => <Text size="sm" className="cw-mono" style={{ wordBreak: "break-all" }}>{i.type === "file content" ? `${i.value.slice(0, 16)}…` : i.value}</Text> },
          { key: "sites", header: "Websites", render: (i) => <Text size="sm">{i.websites.join(", ")}</Text> },
          { key: "seen", header: "Last seen", render: (i) => <Text size="sm">{fmtRelative(i.last)}</Text>, visibleFrom: "md" },
        ]}
      />
    </Card>
  );
}

export function CaseDetailPage() {
  const tid = useTenantId();
  const can = useCan();
  const { caseId } = useParams();
  const base = `/tenants/${tid}/investigation-centre/cases/${caseId}`;
  const q = useQuery({ queryKey: ["case", tid, caseId], queryFn: () => api.get<any>(base), // eslint-disable-line @typescript-eslint/no-explicit-any
    refetchInterval: (query) => (query.state.data?.investigation?.status === "running" ? 4000 : false) });
  const [note, setNote] = useState("");
  const [conclusion, setConclusion] = useState<string | null>(null);
  const refresh = () => q.refetch();
  const addNote = useMutation({ mutationFn: () => api.post(`${base}/notes`, { body: note }), onSuccess: () => { setNote(""); refresh(); }, onError });
  const update = useMutation({ mutationFn: (b: { status?: string; conclusion?: string }) => api.patch(base, b), onSuccess: refresh, onError });
  const investigate = useMutation({ mutationFn: () => api.post(`${base}/investigation`, {}), onSuccess: refresh, onError });
  if (q.error) return <ErrorState error={q.error} onRetry={refresh} />;
  if (!q.data) return <LoadingBlock rows={8} />;
  const c = q.data;
  const inv = c.investigation;
  const manage = can("incidents:manage");
  const text = conclusion ?? c.conclusion ?? "";
  return (
    <>
      <PageHeader title={`${c.reference}: ${c.title}`} description={c.website ?? "Several websites"}
        crumbs={[{ label: "Investigations", to: `/app/${tid}/investigations` }, { label: c.reference }]}
        actions={<Badge size="lg" color={c.status === "open" ? "amber" : "gray"} variant="light">{humanize(c.status)}</Badge>} />
      <Stack>
        {c.hypothesis?.title && (
          <Alert color={CONF_COLOR[c.hypothesis.confidence] ?? "gray"} variant="light" title={`Likely explanation: ${c.hypothesis.title} (${c.hypothesis.confidence} confidence)`}>
            <Text size="sm">{c.hypothesis.detail}</Text>
            {c.hypothesis.reasons?.length > 0 && <Text size="xs" mt={4}>Linked because: {c.hypothesis.reasons.join("; ")}</Text>}
          </Alert>
        )}
        <Section title={`Findings (${c.member_list.length})`}>
          <Stack gap={6}>{c.member_list.map((m: Event) => <EventLine key={m.id} e={m} />)}</Stack>
        </Section>
        <Section title="Entry-point investigation" description="Reads the website's access logs around each malicious file and follows the addresses that used them. Read-only."
          actions={manage && c.website_id && c.status === "open" ? <Button size="xs" loading={investigate.isPending || inv?.status === "running"} onClick={() => investigate.mutate()}>{inv ? "Run again" : "Run investigation"}</Button> : undefined}>
          {!inv ? <Text size="sm" c="dimmed">{c.website_id ? "Not run yet." : "Available for cases about one website."}</Text>
            : inv.status === "running" ? <Text size="sm">Reading logs and records… (started {fmtRelative(inv.started_at)})</Text>
            : inv.status === "failed" ? <Alert color="threat" variant="light" title="The investigation failed">{inv.error}</Alert>
            : <InvestigationResultView inv={inv} />}
        </Section>
        <Section title="Notes">
          <Stack gap="xs">
            {c.notes.length === 0 && <Text size="sm" c="dimmed">No notes yet.</Text>}
            {c.notes.map((n: { at: string; by_name: string; text: string }, i: number) => (
              <Box key={i}><Text size="xs" c="dimmed">{n.by_name} · {fmtDateTime(n.at)}</Text><Text size="sm" style={{ whiteSpace: "pre-wrap" }}>{n.text}</Text></Box>
            ))}
            {manage && c.status === "open" && (
              <Group align="flex-end">
                <Textarea label="Add a note" value={note} onChange={(e) => setNote(e.currentTarget.value)} style={{ flex: 1 }} maxLength={5000} autosize minRows={2} />
                <Button disabled={!note.trim()} loading={addNote.isPending} onClick={() => addNote.mutate()}>Add</Button>
              </Group>
            )}
          </Stack>
        </Section>
        <Section title="Conclusion" description="What happened and what was done. Required to close the case.">
          {manage ? (
            <Stack gap="xs">
              <Textarea label="Conclusion" value={text} onChange={(e) => setConclusion(e.currentTarget.value)} autosize minRows={3} maxLength={10000} />
              <Group>
                <Button variant="default" loading={update.isPending} onClick={() => update.mutate({ conclusion: text })}>Save</Button>
                {c.status === "open"
                  ? <Button disabled={!text.trim()} loading={update.isPending} onClick={() => update.mutate({ status: "closed", conclusion: text })}>Close case</Button>
                  : <Button variant="light" onClick={() => update.mutate({ status: "open" })}>Reopen</Button>}
              </Group>
            </Stack>
          ) : <Text size="sm" style={{ whiteSpace: "pre-wrap" }}>{c.conclusion ?? "Not written yet."}</Text>}
        </Section>
      </Stack>
    </>
  );
}
