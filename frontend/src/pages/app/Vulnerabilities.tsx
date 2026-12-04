import { Alert, Anchor, Badge, Box, Button, Card, Group, List, SimpleGrid, Stack, Text, Tooltip } from "@mantine/core";
import { useState } from "react";
import { notifications } from "@mantine/notifications";
import { IconAlertTriangle, IconRefresh } from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCan, useTenantId } from "../../api/auth";
import { api, errorMessage } from "../../api/client";
import { fmtDate, fmtDateTime, fmtRelative } from "../../components/format";
import { ClassificationBadge, HealthBadge, SeverityBadge } from "../../components/status";
import { DataTable, EmptyState, ErrorState, LoadingBlock, Section } from "../../components/ui";

export interface Component {
  type: "core" | "plugin" | "theme";
  product: string;
  slug: string;
  name: string;
  root: string;
  version: string | null;
  latest_version: string | null;
  release_status: string | null;
  outdated: boolean;
  classification: string;
  detail: string;
  vuln_info: string;
  evaluated_at: string | null;
  open_findings: number;
  needs_verification?: number;
  worst_cvss?: number | null;
  plan?: ComponentPlan;
  exposure?: Exposure;
}

export interface ComponentPlan {
  action: "update" | "remove_or_replace" | "replace" | "none";
  method: "wordpress_org" | "vendor_manual" | "manual_core";
  installed_version: string | null;
  required_version: string | null;
  recommended_version: string | null;
  latest_version: string | null;
  maintained: string;
  notes: string[];
  summary: string;
  steps: string[];
  rollback: string;
  automatable: boolean;
  authorisation: string;
}

export interface Exposure {
  state: "compromise_indicators" | "exposed_no_indicators" | "no_indicators" | "not_checked";
  summary: string;
  indicators: { kind: string; path: string; detail: string }[];
  not_checked: string[];
  exposed: boolean;
}

export interface Explanation {
  technical: Record<"what" | "how" | "who" | "authentication" | "consequences" | "exploitation" | "component" | "fixed_version" | "remediation" | "verification", string>;
  executive: { summary: string; impact: string; decision: string; urgency: string };
  cwe: string[];
  sources: { name: string; id: string; scored_by?: string | null }[];
  not_stated: string[];
}

export interface Finding {
  id: string;
  product: string;
  root: string;
  slug: string;
  external_id: string;
  title: string;
  cve: string | null;
  cvss_score: number | null;
  severity: string | null;
  confidence: "confirmed" | "potential";
  installed_version: string | null;
  patched_versions: string[];
  fix_version?: string | null;
  references: string[];
  status: "open" | "remediated";
  remediation_note: string | null;
  first_detected_at: string;
  remediated_at: string | null;
  known_exploited: boolean;
  kev_due: string | null;
  kev_action: string | null;
  nvd_description: string | null;
  nvd_score?: number | null;
  verification?: { code: string; detail: string; blocking: boolean }[];
  needs_verification?: boolean;
  possible_duplicate?: boolean;
  explanation?: Explanation;
  description?: string | null;
  remediation?: string | null;
  cwe?: string | null;
  cvss_vector?: string | null;
}

interface Provider {
  provider: string;
  label: string;
  state: string;
  detail: string | null;
  last_success_at: string | null;
}

export interface VulnReport {
  components: Component[];
  findings: Finding[];
  summary: Record<string, number>;
  vulnerability_data: "available" | "unavailable";
  notes: string[];
  providers: Provider[];
  evaluated_at: string | null;
}

const SUMMARY_ORDER: [string, string][] = [
  ["confirmed_vulnerable", "Vulnerable"],
  ["potentially_vulnerable", "Potentially vulnerable"],
  ["unsupported", "Unsupported"],
  ["outdated", "Outdated"],
  ["unavailable", "Information unavailable"],
  ["remediated", "Remediated"],
  ["no_known_issues", "No known issues"],
];

const TYPE_LABEL: Record<string, string> = { core: "core", plugin: "plugin", theme: "theme" };

const PROVIDER_STATE: Record<string, string> = { ok: "active", error: "failed", not_configured: "unknown", disabled: "disabled", never_run: "unknown" };

function safeLink(url: string): boolean {
  return /^https?:\/\//i.test(url);
}

function severityKey(f: Finding): string {
  const s = (f.severity ?? "").toLowerCase();
  if (["critical", "high", "medium", "low"].includes(s)) return s;
  const n = f.cvss_score ?? 0;
  return n >= 9 ? "critical" : n >= 7 ? "high" : n >= 4 ? "medium" : n > 0 ? "low" : "informational";
}

function componentLabel(c: { product: string; slug: string; root: string }, comps: Component[]): string {
  const comp = comps.find((x) => x.product === c.product && x.slug === c.slug && x.root === c.root);
  return comp ? `${comp.name} (${TYPE_LABEL[comp.type]})` : c.slug;
}

export function SoftwareVulnerabilitiesPanel({ websiteId }: { websiteId: string }) {
  const tid = useTenantId();
  const can = useCan();
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: ["vulnerabilities", tid, websiteId],
    queryFn: () => api.get<VulnReport>(`/tenants/${tid}/websites/${websiteId}/vulnerabilities`),
  });
  const recheck = useMutation({
    mutationFn: () => api.post<{ message: string }>(`/tenants/${tid}/websites/${websiteId}/vulnerabilities/refresh`),
    onSuccess: (r) => {
      notifications.show({ color: "cyber", title: "Check started", message: r.message });
      setTimeout(() => qc.invalidateQueries({ queryKey: ["vulnerabilities", tid, websiteId] }), 8000);
    },
    onError: (e) => notifications.show({ color: "threat", title: "Could not start the check", message: errorMessage(e) }),
  });

  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  if (!q.data) return <LoadingBlock rows={6} />;
  const d = q.data;
  const open = d.findings.filter((f) => f.status === "open");
  const remediated = d.findings.filter((f) => f.status === "remediated");

  return (
    <Stack gap="md">
      <Section
        title="Software & vulnerabilities"
        description={
          <>
            WordPress core, plugins and themes found by file scans, compared with the latest releases on wordpress.org and with known vulnerabilities (Wordfence Intelligence, CVE details from NVD). Refreshed daily and after every scan
            {d.evaluated_at ? `; last checked ${fmtRelative(d.evaluated_at)}` : ""}.
          </>
        }
        actions={
          can("scans:run") ? (
            <Button variant="default" size="xs" leftSection={<IconRefresh size={14} />} loading={recheck.isPending} onClick={() => recheck.mutate()}>
              Re-check now
            </Button>
          ) : undefined
        }
      >
        {d.notes.length > 0 && (
          <Alert color="amber" variant="light" icon={<IconAlertTriangle />} mb="md" title={d.vulnerability_data === "unavailable" ? "Vulnerability information unavailable" : "Some information is incomplete"}>
            <Stack gap={4}>
              {d.notes.map((n) => (
                <Text key={n} size="sm">{n}</Text>
              ))}
              {d.vulnerability_data === "unavailable" && (
                <Text size="sm">Components below are not reported as safe: without this information CyberWatch cannot tell whether they are vulnerable.</Text>
              )}
            </Stack>
          </Alert>
        )}
        {d.components.length > 0 && (
          <Group gap="xs" mb="md" aria-label="Summary">
            {SUMMARY_ORDER.filter(([k]) => d.summary[k]).map(([k, label]) => (
              <Group key={k} gap={4} wrap="nowrap">
                <ClassificationBadge value={k} />
                <Text size="sm" fw={600} aria-label={`${label}: ${d.summary[k]}`}>{d.summary[k]}</Text>
              </Group>
            ))}
          </Group>
        )}
        <DataTable<Component>
          rows={d.components}
          rowKey={(c) => `${c.product}:${c.root}:${c.slug}`}
          empty={<EmptyState title="No software detected yet" description="WordPress core, plugins and themes are detected during file scans. Run a file scan first." />}
          columns={[
            {
              key: "name", header: "Software", render: (c) => (
                <Box>
                  <Text size="sm" fw={600}>{c.name} <Text span size="xs" c="dimmed">{TYPE_LABEL[c.type]}</Text></Text>
                  {c.root && <Text size="xs" c="dimmed" className="cw-mono">/{c.root}</Text>}
                </Box>
              ),
            },
            {
              key: "version", header: "Version", render: (c) => (
                <Text size="sm" className="cw-mono">
                  {c.version ?? "unknown"}
                  {c.latest_version && c.outdated ? <Text span size="xs" c="dimmed"> → {c.latest_version}</Text> : null}
                </Text>
              ),
            },
            { key: "status", header: "Status", render: (c) => <ClassificationBadge value={c.classification} tooltip={<Text size="xs" maw={320} style={{ whiteSpace: "normal" }}>{c.detail}</Text>} /> },
            { key: "detail", header: "Assessment", render: (c) => <Text size="xs" c="dimmed" maw={420}>{c.detail}</Text>, visibleFrom: "md" },
          ]}
        />
      </Section>

      <Section title={`Open vulnerabilities (${open.length})`} description="Known vulnerabilities that affect the installed versions. Confirmed: the version is in the affected range. Potential: the version or the range could not be compared.">
        {open.length === 0 ? (
          <EmptyState
            title={d.vulnerability_data === "available" ? "No known vulnerabilities affect the installed versions" : "Vulnerability information unavailable"}
            description={d.vulnerability_data === "available" ? "This reflects what the vulnerability sources know today; it is re-checked daily." : "Nothing can be confirmed either way until the vulnerability source answers."}
          />
        ) : (
          <Stack gap="sm">
            {open.map((f) => (
              <FindingCard key={f.id} f={f} label={componentLabel(f, d.components)} />
            ))}
          </Stack>
        )}
      </Section>

      {d.components.some((c) => c.plan && c.plan.action !== "none") && (
        <Section title="Remediation plans" description="What to do for each affected component, how safe it is to do it, and whether there are signs it was already exploited. A vulnerable version means exposure; it does not by itself mean the site was compromised.">
          <Stack gap="sm">
            {d.components.filter((c) => c.plan && c.plan.action !== "none").map((c) => <ComponentPlanCard key={`${c.product}:${c.root}:${c.slug}`} c={c} />)}
          </Stack>
        </Section>
      )}

      {remediated.length > 0 && (
        <Section title={`Remediated (${remediated.length})`} description="Vulnerabilities that affected this website and no longer do. Kept as history.">
          <DataTable<Finding>
            rows={remediated}
            rowKey={(f) => f.id}
            columns={[
              { key: "title", header: "Vulnerability", render: (f) => <Text size="sm">{f.title}{f.cve ? <Text span size="xs" c="dimmed"> {f.cve}</Text> : null}</Text> },
              { key: "component", header: "Software", render: (f) => <Text size="sm">{componentLabel(f, d.components)}</Text>, visibleFrom: "sm" },
              { key: "note", header: "How", render: (f) => <Text size="xs" c="dimmed">{f.remediation_note}</Text>, visibleFrom: "md" },
              { key: "when", header: "Remediated", render: (f) => <Text size="sm">{fmtDate(f.remediated_at)}</Text> },
            ]}
          />
        </Section>
      )}

      <Card>
        <Text size="sm" fw={600} mb="xs">Information sources</Text>
        <SimpleGrid cols={{ base: 1, sm: 3 }} spacing="sm">
          {d.providers.map((p) => (
            <Box key={p.provider}>
              <Group gap={6} wrap="nowrap">
                <HealthBadge state={PROVIDER_STATE[p.state] ?? "unknown"} tooltip={p.detail ?? undefined} />
                <Text size="sm">{p.label}</Text>
              </Group>
              <Text size="xs" c="dimmed">
                {p.state === "not_configured" ? "Not configured" : p.last_success_at ? `Updated ${fmtRelative(p.last_success_at)}` : "Not updated yet"}
              </Text>
            </Box>
          ))}
        </SimpleGrid>
      </Card>
    </Stack>
  );
}

function FindingCard({ f, label }: { f: Finding; label: string }) {
  const fix = f.fix_version !== undefined ? f.fix_version : f.patched_versions.length ? f.patched_versions[0] : null;
  return (
    <Card withBorder padding="sm">
      <Group justify="space-between" align="flex-start" wrap="nowrap">
        <Box>
          <Text size="sm" fw={600}>{f.title}</Text>
          <Text size="xs" c="dimmed">
            {label} {f.installed_version ?? "(version unknown)"} · first detected {fmtDateTime(f.first_detected_at)}
          </Text>
        </Box>
        <Group gap={6} wrap="nowrap">
          {f.known_exploited && (
            <Tooltip label="Listed by CISA as exploited in the wild (Known Exploited Vulnerabilities)">
              <Badge color="threat" variant="filled" styles={{ root: { textTransform: "none" } }}>Actively exploited</Badge>
            </Tooltip>
          )}
          <SeverityBadge severity={severityKey(f)} />
        </Group>
      </Group>
      <Group gap="md" mt={6}>
        {f.cvss_score != null && <Text size="xs">CVSS {f.cvss_score.toFixed(1)}</Text>}
        {f.cve && (
          <Anchor size="xs" href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(f.cve)}`} target="_blank" rel="noopener noreferrer nofollow">
            {f.cve}
          </Anchor>
        )}
        <Text size="xs">{f.confidence === "confirmed" ? "Confirmed for this version" : f.needs_verification ? "Needs verification before it is treated as confirmed" : "Potential: version could not be compared"}</Text>
        {f.possible_duplicate && <Badge size="xs" color="gray" variant="light">Possible duplicate</Badge>}
      </Group>
      {(f.verification ?? []).length > 0 && (
        <Stack gap={2} mt={6}>
          {(f.verification ?? []).map((v) => (
            <Text key={v.code} size="xs" c={v.blocking ? "amber.8" : "dimmed"}>{v.blocking ? "Verify: " : "Note: "}{v.detail}</Text>
          ))}
        </Stack>
      )}
      <Text size="sm" mt={6}>
        {fix ? `Fix: update to ${fix} or later.` : "No fixed version is published yet: remove or replace this software, or apply the vendor's mitigation."}
      </Text>
      {f.known_exploited && f.kev_action && <Text size="xs" c="dimmed">CISA required action: {f.kev_action}{f.kev_due ? ` (due ${f.kev_due})` : ""}</Text>}
      {f.remediation && <Text size="xs" mt={4}>Wordfence remediation: {f.remediation}</Text>}
      {f.cwe && <Text size="xs" c="dimmed">Weakness: {f.cwe}</Text>}
      {(f.description || f.nvd_description) && <Text size="xs" c="dimmed" mt={4} lineClamp={4}>{f.description || f.nvd_description}</Text>}
      {f.explanation && <ExplanationBlock e={f.explanation} />}
      {f.references.filter(safeLink).length > 0 && (
        <Group gap="sm" mt={4}>
          {f.references.filter(safeLink).slice(0, 3).map((r, i) => (
            <Anchor key={r} size="xs" href={r} target="_blank" rel="noopener noreferrer nofollow">Reference {i + 1}</Anchor>
          ))}
        </Group>
      )}
    </Card>
  );
}

const EXPLANATION_ROWS: [keyof Explanation["technical"], string][] = [
  ["what", "What it is"], ["how", "How it works"], ["who", "Who could exploit it"], ["authentication", "Login required"],
  ["consequences", "Possible consequences"], ["exploitation", "Known exploitation"], ["component", "Affected component"],
  ["fixed_version", "Fixed version"], ["remediation", "Safest remediation"], ["verification", "How the fix is verified"],
];

/** The 10-point explanation (technical) or the executive summary, built only from the vulnerability sources. */
export function ExplanationBlock({ e }: { e: Explanation }) {
  const [open, setOpen] = useState<"none" | "technical" | "executive">("none");
  return (
    <Box mt={6}>
      <Group gap="xs">
        <Button size="compact-xs" variant={open === "technical" ? "light" : "subtle"} onClick={() => setOpen(open === "technical" ? "none" : "technical")}>Technical explanation</Button>
        <Button size="compact-xs" variant={open === "executive" ? "light" : "subtle"} onClick={() => setOpen(open === "executive" ? "none" : "executive")}>Executive summary</Button>
      </Group>
      {open === "technical" && (
        <Stack gap={4} mt={6}>
          {EXPLANATION_ROWS.map(([k, label]) => (
            <Box key={k}><Text size="xs" fw={600}>{label}</Text><Text size="xs">{e.technical[k]}</Text></Box>
          ))}
          <Text size="xs" c="dimmed">Sources: {e.sources.map((s) => `${s.name} ${s.id}${s.scored_by ? ` (scored by ${s.scored_by})` : ""}`).join("; ")}{e.cwe.length ? ` · ${e.cwe.join(", ")}` : ""}</Text>
        </Stack>
      )}
      {open === "executive" && (
        <Stack gap={4} mt={6}>
          <Text size="xs">{e.executive.summary}</Text>
          <Text size="xs"><b>Business impact:</b> {e.executive.impact}</Text>
          <Text size="xs"><b>Decision needed:</b> {e.executive.decision}</Text>
          <Text size="xs"><b>Urgency:</b> {e.executive.urgency}</Text>
        </Stack>
      )}
    </Box>
  );
}

const EXPOSURE_BADGE: Record<Exposure["state"], [string, string]> = {
  compromise_indicators: ["Signs of compromise", "threat"],
  exposed_no_indicators: ["Exposed, no sign of exploitation", "amber"],
  no_indicators: ["No indicators", "secure"],
  not_checked: ["Not checked", "gray"],
};
const METHOD_LABEL: Record<ComponentPlan["method"], string> = {
  wordpress_org: "wordpress.org package (Trust Data can install the verified official package after authorisation)",
  vendor_manual: "Vendor update (premium or custom: guided manual update)",
  manual_core: "WordPress core (manual update; the database update runs in wp-admin)",
};

/** One component's remediation plan and its exposure-versus-compromise assessment. */
export function ComponentPlanCard({ c }: { c: Component }) {
  const p = c.plan;
  const x = c.exposure;
  if (!p) return null;
  const [label, color] = x ? EXPOSURE_BADGE[x.state] : ["", "gray"];
  return (
    <Card withBorder padding="sm">
      <Group justify="space-between" wrap="nowrap" align="flex-start">
        <Box>
          <Text size="sm" fw={600}>{c.name} {c.version ?? ""}{c.root ? <Text span size="xs" c="dimmed" className="cw-mono"> /{c.root}</Text> : null}</Text>
          <Text size="xs" c="dimmed">{METHOD_LABEL[p.method]}</Text>
        </Box>
        {x && <Badge color={color} variant="light" styles={{ root: { textTransform: "none" } }}>{label}</Badge>}
      </Group>
      <Text size="sm" mt={6}>{p.summary}</Text>
      {p.notes.map((n) => <Text key={n} size="xs" c="dimmed">{n}</Text>)}
      {x && <Text size="xs" mt={6}>{x.summary}</Text>}
      {x && x.indicators.map((i) => <Text key={`${i.kind}${i.path}${i.detail}`} size="xs" c="threat.7" className="cw-mono">{i.detail} · {i.path}</Text>)}
      {x && <Text size="xs" c="dimmed">Not checked yet (needs the WordPress connector): {x.not_checked.join("; ")}.</Text>}
      <Text size="xs" fw={600} mt={6}>Steps</Text>
      <List size="xs" type="ordered">{p.steps.map((s) => <List.Item key={s}>{s}</List.Item>)}</List>
      <Text size="xs" mt={4}><b>Rollback:</b> {p.rollback}</Text>
      <Text size="xs" c="dimmed" mt={2}>{p.authorisation}</Text>
    </Card>
  );
}

interface OrgSummary {
  unique_vulnerabilities: number;
  affected_websites: number;
  affected_installations: number;
  findings: number;
  confirmed: number;
  potential: number;
  needs_verification: number;
  possible_duplicates: number;
  known_exploited: number;
  by_severity: Record<string, number>;
  top_vulnerabilities: { id: string; cve: string | null; title: string; cvss_score: number | null; severity: string | null; known_exploited: boolean; websites: number; installations: { website: string; root: string; component: string; installed_version: string | null; fix_version: string | null; needs_verification: boolean }[] }[];
  websites: { website_id: string; website: string; findings: number; vulnerabilities: number; installations: number; worst_cvss: number | null; needs_verification: number }[];
}

/** Organisation-wide vulnerabilities: each counted once, with every affected installation listed separately. */
export function OrganisationVulnerabilities({ base }: { base: string }) {
  const tid = useTenantId();
  const q = useQuery({ queryKey: ["vuln-summary", tid], queryFn: () => api.get<OrgSummary>(`/tenants/${tid}/vulnerabilities/summary`), enabled: !!tid, retry: false });
  const s = q.data;
  if (!s || s.findings === 0) return null;
  return (
    <Section title="Vulnerabilities across your websites" description="Each vulnerability is counted once; every website and installation it affects is listed separately. Severity (how bad it is) and confidence (how sure the match is) are shown apart.">
      <Group gap="lg" mb="sm">
        <Text size="sm"><b>{s.unique_vulnerabilities}</b> unique vulnerabilities</Text>
        <Text size="sm"><b>{s.affected_installations}</b> affected installations on <b>{s.affected_websites}</b> website{s.affected_websites === 1 ? "" : "s"}</Text>
        <Text size="sm"><b>{s.confirmed}</b> confirmed · <b>{s.potential}</b> potential{s.needs_verification ? ` (${s.needs_verification} to verify)` : ""}</Text>
        {s.known_exploited > 0 && <Badge color="threat">{s.known_exploited} actively exploited</Badge>}
      </Group>
      <Group gap="xs" mb="sm">
        {["critical", "high", "medium", "low"].filter((k) => s.by_severity[k]).map((k) => (
          <Group key={k} gap={4}><SeverityBadge severity={k} /><Text size="sm" fw={600}>{s.by_severity[k]}</Text></Group>
        ))}
      </Group>
      <DataTable
        rows={s.top_vulnerabilities.slice(0, 10)}
        rowKey={(v) => v.id}
        columns={[
          { key: "v", header: "Vulnerability", render: (v) => <Box><Text size="sm">{v.title}</Text><Text size="xs" c="dimmed">{v.cve ?? v.id}{v.cvss_score != null ? ` · CVSS ${v.cvss_score.toFixed(1)}` : ""}{v.known_exploited ? " · actively exploited" : ""}</Text></Box> },
          { key: "where", header: "Affected installations", render: (v) => <Stack gap={0}>{v.installations.map((i) => <Text key={`${i.website}${i.root}${i.component}`} size="xs">{i.website}{i.root ? ` /${i.root}` : ""} · {i.component} {i.installed_version ?? "?"}{i.fix_version ? ` → ${i.fix_version}` : ""}{i.needs_verification ? " (verify)" : ""}</Text>)}</Stack> },
        ]}
      />
      <Text size="xs" c="dimmed" mt="xs">Per-website details: open a website from <Anchor href={`${base}/websites`} size="xs">Websites</Anchor> and its Software & vulnerabilities tab.</Text>
    </Section>
  );
}
