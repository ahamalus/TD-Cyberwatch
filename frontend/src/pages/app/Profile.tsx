/** Website security profile: everything about one website's security on one printable page. */
import { Alert, Anchor, Badge, Box, Button, Grid, Group, SimpleGrid, Stack, Text, Title } from "@mantine/core";
import { IconPrinter } from "@tabler/icons-react";
import { useQuery } from "@tanstack/react-query";
import { lazy, Suspense } from "react";
import { Link, useParams } from "react-router-dom";
import { useTenantId } from "../../api/auth";
import { api } from "../../api/client";
import type { Recommendation } from "../../api/types";
import { fmtDateTime, fmtRelative, humanize } from "../../components/format";
import { type Plan, PlanResult, PlanStatus } from "../../components/plan";
import { CleanedBadge, GradeBadge, RecommendationList, SecuredBadge } from "../../components/posture";
import { ClassificationBadge, HealthBadge, SeverityBadge, ThreatTierBadge } from "../../components/status";
import { ErrorState, LoadingBlock, PageHeader, Section } from "../../components/ui";

const ScoreHistory = lazy(() => import("../../components/charts").then((m) => ({ default: m.ScoreHistory })));

/* eslint-disable @typescript-eslint/no-explicit-any */

interface Profile {
  website: { id: string; name: string; url: string; environment: string; hosting: string | null; platform: string | null; verification: string; last_scan_at: string | null; baseline_at: string | null };
  security: any;
  recommendations: Recommendation[];
  software: { summary: Record<string, number>; vulnerability_data: string; notes: string[]; issues: any[]; total: number; open_findings: any[] };
  threats: { summary: Record<string, number>; files: any[]; persistence_checks: any[]; open_persistence: any[] };
  incidents: { open_by_severity: Record<string, number>; open_total: number; recent: any[] };
  remediation: Plan | null;
  cases: { id: string; reference: string; title: string; status: string; updated_at: string }[];
  coverage: { overall: string; checks: any[]; reasons: string[] };
  availability: { status: string | null; checked_at: string | null; tls: string | null; tls_expires_at: string | null };
  activity: { id: string; kind: string; at: string; title: string; severity: string }[];
}

const CHECK: Record<string, [string, string]> = {
  pass: ["secure", "Passed"], fail: ["threat", "Failed"], missing: ["threat", "Needs confirmation"], not_checked: ["gray", "Not checked"],
  pending: ["info", "Pending"], not_applicable: ["gray", "Not applicable"], passed: ["secure", "Nothing found"], attention: ["threat", "Needs attention"],
};

function CheckBadge({ s }: { s: string }) {
  const [c, l] = CHECK[s] ?? ["gray", humanize(s)];
  return <Badge size="sm" variant="light" color={c} styles={{ root: { textTransform: "none", flexShrink: 0 } }}>{l}</Badge>;
}

export function WebsiteProfilePage() {
  const tid = useTenantId();
  const { websiteId } = useParams();
  const base = `/app/${tid}`;
  const q = useQuery({ queryKey: ["profile", tid, websiteId], queryFn: () => api.get<Profile>(`/tenants/${tid}/websites/${websiteId}/profile`) });
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  if (!q.data) return <LoadingBlock rows={10} />;
  const p = q.data;
  const s = p.security;
  return (
    <>
      <PageHeader
        title={`Security profile: ${p.website.name}`}
        description={<Anchor href={p.website.url} target="_blank" rel="noopener noreferrer" size="sm">{p.website.url}</Anchor>}
        crumbs={[{ label: "Websites", to: `${base}/websites` }, { label: p.website.name, to: `${base}/websites/${p.website.id}` }, { label: "Security profile" }]}
        actions={<Button variant="default" leftSection={<IconPrinter size={16} />} onClick={() => window.print()}>Print or save as PDF</Button>}
      />
      <Stack>
        <Section title="Summary" description={`Generated ${fmtDateTime(new Date().toISOString())}. Based on CyberWatch's recorded checks.`}>
          <Grid>
            <Grid.Col span={{ base: 12, sm: 4 }}>
              <Group gap="sm" align="flex-end">
                <Title order={2} aria-label={s.score == null ? "No score yet" : `Security score ${s.score} out of 100`}>{s.score ?? "–"}</Title>
                <Text size="sm" c="dimmed" mb={4}>/ 100</Text>
                <Box mb={4}><GradeBadge grade={s.grade} /></Box>
              </Group>
              {s.trend_7d ? <Text size="xs">{s.trend_7d > 0 ? "▲" : "▼"} {Math.abs(s.trend_7d)} points in 7 days</Text> : null}
              <Stack gap={6} mt="sm">
                <Group gap={6}><Text size="sm" fw={600} w={70}>Malware</Text><CleanedBadge status={s.cleaned.status} /></Group>
                <Group gap={6}><Text size="sm" fw={600} w={70}>Secured</Text><SecuredBadge status={s.secured.status} /></Group>
              </Stack>
            </Grid.Col>
            <Grid.Col span={{ base: 12, sm: 8 }}>
              <Text size="sm">{s.executive_summary}</Text>
              <SimpleGrid cols={{ base: 2, sm: 4 }} mt="sm" spacing="xs">
                <KV k="Platform" v={p.website.platform ?? "Not detected"} />
                <KV k="Hosting" v={p.website.hosting ?? "Not connected"} />
                <KV k="Last scan" v={p.website.last_scan_at ? fmtRelative(p.website.last_scan_at) : "Never"} />
                <KV k="Monitoring" v={humanize(p.coverage.overall)} />
              </SimpleGrid>
              <Box mt="sm"><Suspense fallback={null}><ScoreHistory data={s.history} height={110} /></Suspense></Box>
            </Grid.Col>
          </Grid>
        </Section>

        <Section title="What to do next"><RecommendationList items={p.recommendations} base={base} /></Section>

        <Grid>
          <Grid.Col span={{ base: 12, md: 6 }}>
            <Section title={s.secured.label}>
              <Stack gap={6}>
                {s.secured.checks.map((c: any) => (
                  <Group key={c.key} justify="space-between" wrap="nowrap" align="flex-start">
                    <Box miw={0}><Text size="sm">{c.label}</Text><Text size="xs" c="dimmed">{c.detail}</Text></Box>
                    <CheckBadge s={c.status} />
                  </Group>
                ))}
              </Stack>
            </Section>
          </Grid.Col>
          <Grid.Col span={{ base: 12, md: 6 }}>
            <Section title="How the score is made" description="Starts at 100; each category below takes points off (capped).">
              <Stack gap={6}>
                {s.components.length === 0 ? <Text size="sm" c="dimmed">{s.reason}</Text> : s.components.map((c: any) => (
                  <Group key={c.key} justify="space-between" wrap="nowrap" align="flex-start">
                    <Box miw={0}><Text size="sm">{c.label}</Text><Text size="xs" c="dimmed">{c.items.length ? c.items.slice(0, 3).join("; ") : c.detail}</Text></Box>
                    <Text size="sm" fw={600} c={c.deduction ? "var(--mantine-color-threat-text)" : undefined}>{c.deduction ? `−${c.deduction}` : "0"}</Text>
                  </Group>
                ))}
              </Stack>
            </Section>
          </Grid.Col>
        </Grid>

        <Section title="Malware and risky code" actions={<Anchor component={Link} to={`${base}/websites/${p.website.id}?tab=threats`} size="sm" className="cw-no-print">Details →</Anchor>}>
          {p.threats.files.length === 0 ? <Text size="sm" c="dimmed">None found by the last scan.</Text> : (
            <Stack gap={6}>
              {p.threats.files.map((f: any) => (
                <Group key={f.path} justify="space-between" wrap="nowrap" align="flex-start">
                  <Box miw={0}><Text size="sm" className="cw-mono" style={{ wordBreak: "break-all" }}>{f.path}</Text>{f.summary && <Text size="xs" c="dimmed">{f.summary}</Text>}</Box>
                  <ThreatTierBadge tier={f.tier} />
                </Group>
              ))}
            </Stack>
          )}
          <Text size="sm" fw={650} mt="md" mb={4}>Ways back in</Text>
          <Stack gap={4}>
            {p.threats.persistence_checks.map((c: any) => (
              <Group key={c.key} justify="space-between" wrap="nowrap"><Text size="sm">{c.label}</Text><CheckBadge s={c.status} /></Group>
            ))}
          </Stack>
        </Section>

        <Section title="Software and vulnerabilities" description={`${p.software.total} component(s) detected.`}
          actions={<Anchor component={Link} to={`${base}/websites/${p.website.id}?tab=software`} size="sm" className="cw-no-print">Details →</Anchor>}>
          {p.software.notes.map((n) => <Alert key={n} color="amber" variant="light" mb="xs">{n}</Alert>)}
          {p.software.issues.length === 0 ? <Text size="sm" c="dimmed">No vulnerable, unsupported or outdated components found.</Text> : (
            <Stack gap={6}>
              {p.software.issues.map((c: any) => (
                <Group key={`${c.product}${c.root}${c.slug}`} justify="space-between" wrap="nowrap" align="flex-start">
                  <Box miw={0}><Text size="sm">{c.name} {c.version ?? ""}</Text><Text size="xs" c="dimmed">{c.detail}</Text></Box>
                  <ClassificationBadge value={c.classification} />
                </Group>
              ))}
            </Stack>
          )}
        </Section>

        <Grid>
          <Grid.Col span={{ base: 12, md: 6 }}>
            <Section title={`Open incidents (${p.incidents.open_total})`}>
              {p.incidents.recent.length === 0 ? <Text size="sm" c="dimmed">None open.</Text> : (
                <Stack gap={6}>
                  {p.incidents.recent.map((i: any) => (
                    <Group key={i.id} justify="space-between" wrap="nowrap" align="flex-start">
                      <Anchor component={Link} to={`${base}/incidents/${i.id}`} size="sm">{i.reference}: {i.title}</Anchor>
                      <SeverityBadge severity={i.severity} />
                    </Group>
                  ))}
                </Stack>
              )}
            </Section>
          </Grid.Col>
          <Grid.Col span={{ base: 12, md: 6 }}>
            <Section title="Clean-up and investigations">
              {p.remediation ? (
                <Group gap="xs" mb="sm"><Text size="sm">Remediation plan:</Text><PlanStatus s={p.remediation.status} />{p.remediation.outcome && <PlanResult r={p.remediation.outcome.result} />}</Group>
              ) : <Text size="sm" c="dimmed" mb="sm">No remediation plan.</Text>}
              {p.cases.length === 0 ? <Text size="sm" c="dimmed">No investigation cases.</Text> : p.cases.map((c) => (
                <Text key={c.id} size="sm"><Anchor component={Link} to={`${base}/investigations/cases/${c.id}`}>{c.reference}</Anchor> {c.title} · {humanize(c.status)}</Text>
              ))}
            </Section>
          </Grid.Col>
        </Grid>

        <Grid>
          <Grid.Col span={{ base: 12, md: 6 }}>
            <Section title="Monitoring coverage">
              <Stack gap={6}>
                {p.coverage.checks.map((c: any) => (
                  <Group key={c.key} justify="space-between" wrap="nowrap"><Text size="sm">{c.label}</Text><HealthBadge state={c.state} /></Group>
                ))}
              </Stack>
            </Section>
          </Grid.Col>
          <Grid.Col span={{ base: 12, md: 6 }}>
            <Section title="Recent activity (30 days)">
              {p.activity.length === 0 ? <Text size="sm" c="dimmed">Nothing recorded.</Text> : (
                <Stack gap={4}>
                  {p.activity.map((e) => <Text key={e.id} size="xs"><Text span c="dimmed">{fmtDateTime(e.at)}</Text> {e.title}</Text>)}
                </Stack>
              )}
            </Section>
          </Grid.Col>
        </Grid>
      </Stack>
    </>
  );
}

function KV({ k, v }: { k: string; v: string }) {
  return <Box><Text size="xs" c="dimmed">{k}</Text><Text size="sm" fw={600}>{v}</Text></Box>;
}
