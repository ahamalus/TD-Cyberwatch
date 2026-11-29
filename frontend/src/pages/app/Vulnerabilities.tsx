import { Alert, Anchor, Badge, Box, Button, Card, Group, SimpleGrid, Stack, Text, Tooltip } from "@mantine/core";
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
        <Text size="xs">{f.confidence === "confirmed" ? "Confirmed for this version" : "Potential: version could not be compared"}</Text>
      </Group>
      <Text size="sm" mt={6}>
        {fix ? `Fix: update to ${fix} or later.` : "No fixed version is published yet: remove or replace this software, or apply the vendor's mitigation."}
      </Text>
      {f.known_exploited && f.kev_action && <Text size="xs" c="dimmed">CISA required action: {f.kev_action}{f.kev_due ? ` (due ${f.kev_due})` : ""}</Text>}
      {f.remediation && <Text size="xs" mt={4}>Wordfence remediation: {f.remediation}</Text>}
      {f.cwe && <Text size="xs" c="dimmed">Weakness: {f.cwe}</Text>}
      {(f.description || f.nvd_description) && <Text size="xs" c="dimmed" mt={4} lineClamp={4}>{f.description || f.nvd_description}</Text>}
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
