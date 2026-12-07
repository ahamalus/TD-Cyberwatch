import { Anchor, Box, Grid, Group, SimpleGrid, Text, Title } from "@mantine/core";
import { lazy, Suspense } from "react";
import { Link } from "react-router-dom";
import type { FleetSecurity } from "../../api/types";
import { CleanedBadge, GradeBadge, RecommendationList, SecuredBadge } from "../../components/posture";
import { DataTable, EmptyState, Section } from "../../components/ui";

const ScoreHistory = lazy(() => import("../../components/charts").then((m) => ({ default: m.ScoreHistory })));

/** Dashboard section: the organisation's security posture across websites. */
export function FleetSecuritySection({ s, base }: { s: FleetSecurity; base: string }) {
  const infected = s.cleaned.infected ?? 0;
  const notSecured = s.secured.not_secured ?? 0;
  const vulnerable = (s.software.confirmed_vulnerable ?? 0) + (s.software.unsupported ?? 0);
  return (
    <Section title="Security posture" description="Scores, malware and secured status of every website, weakest first, with the most important actions.">
      <Grid>
        <Grid.Col span={{ base: 12, md: 4 }}>
          <Group gap="sm" align="flex-end">
            <Title order={2} aria-label={s.average_score == null ? "No average score yet" : `Average security score ${s.average_score} out of 100`}>{s.average_score ?? "–"}</Title>
            <Text size="sm" c="dimmed" mb={4}>average / 100</Text>
            {s.average_grade && <Box mb={4}><GradeBadge grade={s.average_grade} /></Box>}
          </Group>
          <Text size="xs" c="dimmed" mt={4}>
            {Object.entries(s.grades).filter(([, n]) => n).map(([g, n]) => `${n} × ${g}`).join(" · ") || "No scores yet"}{s.unscored ? ` · ${s.unscored} not scored yet` : ""}
          </Text>
          <Box mt="sm"><Suspense fallback={null}><ScoreHistory data={s.trend} height={110} /></Suspense></Box>
        </Grid.Col>
        <Grid.Col span={{ base: 12, md: 8 }}>
          <SimpleGrid cols={{ base: 2, sm: 4 }} spacing="xs" mb="md">
            <Fig label="Infected websites" value={infected} bad={infected > 0} />
            <Fig label="Not secured" value={notSecured} bad={notSecured > 0} />
            <Fig label="Vulnerable or unsupported software" value={vulnerable} bad={vulnerable > 0} />
            <Fig label="Open ways back in" value={s.open_persistence} bad={s.open_persistence > 0} />
          </SimpleGrid>
          <Text size="sm" fw={650} mb={4}>What to do next</Text>
          <RecommendationList items={s.recommendations} base={base} showWebsite />
        </Grid.Col>
      </Grid>
      <Box mt="md">
        <DataTable
          rows={s.websites}
          rowKey={(w) => w.id}
          empty={<EmptyState title="No websites yet" />}
          columns={[
            { key: "name", header: "Website", render: (w) => <Anchor component={Link} to={`${base}/websites/${w.id}/profile`} size="sm" fw={600}>{w.name}</Anchor> },
            { key: "grade", header: "Score", render: (w) => <Group gap={6} wrap="nowrap"><GradeBadge grade={w.grade} score={w.score} />{w.trend_7d ? <Text size="xs" c={w.trend_7d > 0 ? "secure.7" : "threat.7"}>{w.trend_7d > 0 ? "▲" : "▼"}{Math.abs(w.trend_7d)}</Text> : null}</Group> },
            { key: "malware", header: "Malware", render: (w) => <CleanedBadge status={w.cleaned} /> },
            { key: "secured", header: "Secured", render: (w) => <SecuredBadge status={w.secured} />, visibleFrom: "sm" },
            { key: "issue", header: "Main issue", render: (w) => <Text size="sm">{w.top_issue ?? "—"}</Text>, visibleFrom: "md" },
          ]}
        />
      </Box>
    </Section>
  );
}

function Fig({ label, value, bad }: { label: string; value: number; bad: boolean }) {
  return (
    <Box>
      <Text size="xl" fw={700} c={bad ? "var(--mantine-color-threat-text)" : undefined}>{value}</Text>
      <Text size="xs" c="dimmed">{label}</Text>
    </Box>
  );
}
