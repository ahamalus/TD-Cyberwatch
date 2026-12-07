import { Accordion, Alert, Badge, Box, Code, Group, List, Stack, Table, Text } from "@mantine/core";
import { IconInfoCircle } from "@tabler/icons-react";
import { useQuery } from "@tanstack/react-query";
import { useTenantId } from "../../api/auth";
import { api } from "../../api/client";
import { fmtDateTime, fmtRelative, humanize } from "../../components/format";
import { CheckStatusBadge, SeverityBadge, ThreatTierBadge } from "../../components/status";
import { EmptyState, ErrorState, LoadingBlock, Section } from "../../components/ui";

interface Indicator {
  key: string;
  weight: number;
  title: string;
  impact: string;
  lines: { line: number; excerpt: string }[];
}

interface Analysis {
  mode: "full" | "injected";
  score: number;
  level: string;
  official_ref: string | null;
  analysed_at: string;
  summary: string;
  impact: string;
  remediation: string;
  false_positive: { likelihood: "unlikely" | "possible" | "likely"; reason: string };
  indicators: Indicator[];
  functions: string[];
  obfuscation: { score: number; reasons?: string[] };
  injected: { line: number; text: string }[] | null;
  removed_lines: number;
}

export interface ThreatFile {
  path: string;
  tier: string;
  tier_label: string;
  risk_score: number | null;
  risk_level: string | null;
  malware_status: string | null;
  signatures: { name: string; explanation: string }[];
  vendor_status: string | null;
  vendor_ref: string | null;
  first_seen_at: string;
  locations: string[];
  analysis: Analysis | null;
}

interface Check {
  key: string;
  label: string;
  status: string;
  detail: string;
  open_findings: number;
}

interface PFinding {
  id: string;
  check: string;
  check_label: string;
  path: string;
  severity: string;
  title: string;
  detail: string;
  evidence: { line: number; text: string }[];
  status: "open" | "resolved";
  first_detected_at: string;
  resolved_at: string | null;
}

export interface ThreatReport {
  files: ThreatFile[];
  summary: Record<string, number>;
  persistence: { checks: Check[]; findings: PFinding[] };
  last_scan_at: string | null;
}

const TIER_ORDER = ["confirmed", "likely", "suspicious", "low"];
const FP_LABEL: Record<string, string> = { unlikely: "False positive unlikely", possible: "Could be legitimate", likely: "Probably legitimate" };
const LOCATION_LABEL: Record<string, string> = {
  script_in_upload_dir: "script in an upload folder",
  suspicious_filename: "name used by attack tools",
  hidden_script: "hidden script",
  double_extension: "disguised extension",
  unexpected_in_release: "not part of the official release",
};

export function ThreatsPanel({ websiteId }: { websiteId: string }) {
  const tid = useTenantId();
  const q = useQuery({ queryKey: ["threats", tid, websiteId], queryFn: () => api.get<ThreatReport>(`/tenants/${tid}/websites/${websiteId}/threats`) });
  if (q.error) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  if (!q.data) return <LoadingBlock rows={6} />;
  const d = q.data;
  const open = d.persistence.findings.filter((f) => f.status === "open");
  const resolved = d.persistence.findings.filter((f) => f.status === "resolved");
  return (
    <Stack gap="md">
      <Section
        title="Malware and risky code"
        description="Files flagged by the antivirus (ClamAV), the web-shell rules (YARA) or CyberWatch's code analysis, with how confident the finding is. Code is analysed on CyberWatch's servers only and is never run. Files identical to the official WordPress release are not listed."
      >
        {d.files.length > 0 && (
          <Group gap="xs" mb="md" aria-label="Summary">
            {TIER_ORDER.filter((t) => d.summary[t]).map((t) => (
              <Group key={t} gap={4} wrap="nowrap">
                <ThreatTierBadge tier={t} />
                <Text size="sm" fw={600}>{d.summary[t]}</Text>
              </Group>
            ))}
          </Group>
        )}
        {d.files.length === 0 ? (
          <EmptyState title={d.last_scan_at ? "No malicious or risky code found" : "Not scanned yet"} description={d.last_scan_at ? `Last scan ${fmtRelative(d.last_scan_at)}. This reflects what the scanners and the code analysis recognise.` : "Run a file scan to analyse this website."} />
        ) : (
          <Accordion variant="separated" multiple>
            {d.files.map((f) => <FileItem key={f.path} f={f} />)}
          </Accordion>
        )}
      </Section>

      <Section title="Ways back in (persistence checks)" description="Attackers leave ways to return after a clean-up. A website is only secured when these are closed. Checks that need database access are shown as not checked, never as passed.">
        <Table.ScrollContainer minWidth={480}>
          <Table verticalSpacing="xs">
            <Table.Tbody>
              {d.persistence.checks.map((c) => (
                <Table.Tr key={c.key}>
                  <Table.Td><Text size="sm" fw={600}>{c.label}</Text><Text size="xs" c="dimmed">{c.detail}</Text></Table.Td>
                  <Table.Td ta="right"><CheckStatusBadge status={c.status} /></Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Table.ScrollContainer>
        {open.length > 0 && (
          <Stack gap="sm" mt="md">
            {open.map((f) => (
              <Alert key={f.id} color={f.severity === "low" ? "gray" : f.severity === "medium" ? "amber" : "threat"} variant="light" icon={<IconInfoCircle />}
                title={<Group gap="xs"><Text size="sm" fw={600}>{f.title}</Text><SeverityBadge severity={f.severity} /></Group>}>
                <Text size="xs" className="cw-mono" mb={4}>{f.path}</Text>
                <Text size="sm">{f.detail}</Text>
                {f.evidence.length > 0 && (
                  <Code block mt="xs">{f.evidence.map((e) => `${e.line}: ${e.text}`).join("\n")}</Code>
                )}
                <Text size="xs" c="dimmed" mt={4}>First found {fmtDateTime(f.first_detected_at)}</Text>
              </Alert>
            ))}
          </Stack>
        )}
        {resolved.length > 0 && (
          <Text size="xs" c="dimmed" mt="sm">
            Resolved: {resolved.map((f) => `${f.title} (${f.path}, ${fmtDateTime(f.resolved_at)})`).join("; ")}
          </Text>
        )}
      </Section>
    </Stack>
  );
}

function FileItem({ f }: { f: ThreatFile }) {
  const a = f.analysis;
  return (
    <Accordion.Item value={f.path}>
      <Accordion.Control>
        <Group justify="space-between" wrap="nowrap" gap="sm">
          <Box style={{ minWidth: 0 }}>
            <Text size="sm" fw={600} className="cw-mono" truncate>{f.path}</Text>
            <Text size="xs" c="dimmed" lineClamp={1}>{a?.summary ?? f.signatures.map((s) => s.explanation).join(" ")}</Text>
          </Box>
          <Group gap={6} wrap="nowrap">
            {f.risk_score != null && <Badge variant="light" color="gray" styles={{ root: { textTransform: "none" } }}>Risk {f.risk_score}/100</Badge>}
            <ThreatTierBadge tier={f.tier} />
          </Group>
        </Group>
      </Accordion.Control>
      <Accordion.Panel>
        <Stack gap="xs">
          {f.signatures.length > 0 && (
            <Box>
              <Text size="xs" fw={650} c="dimmed" tt="uppercase">Scanner matches</Text>
              <List size="sm">{f.signatures.map((s) => <List.Item key={s.name}><Code>{s.name}</Code> {s.explanation}</List.Item>)}</List>
            </Box>
          )}
          {f.locations.length > 0 && <Text size="sm">Location: {f.locations.map((l) => LOCATION_LABEL[l] ?? humanize(l)).join(", ")}.</Text>}
          {a && (
            <>
              {a.mode === "injected" && (
                <Text size="sm">Compared with the official copy ({a.official_ref}): {a.injected?.length ?? 0} line(s) added or changed{a.removed_lines ? `, ${a.removed_lines} removed` : ""}. Only those lines were analysed.</Text>
              )}
              <Box>
                <Text size="xs" fw={650} c="dimmed" tt="uppercase">What was found</Text>
                <Stack gap={6} mt={4}>
                  {a.indicators.map((i) => (
                    <Box key={i.key}>
                      <Text size="sm" fw={600}>{i.title} <Text span size="xs" c="dimmed">(+{i.weight})</Text></Text>
                      {i.lines.filter((l) => l.line > 0).length > 0 ? (
                        <Code block>{i.lines.filter((l) => l.line > 0).map((l) => `line ${l.line}: ${l.excerpt}`).join("\n")}</Code>
                      ) : i.lines[0] ? <Text size="xs" c="dimmed">{i.lines[0].excerpt}</Text> : null}
                    </Box>
                  ))}
                </Stack>
              </Box>
              {a.functions.length > 0 && <Text size="sm">In function(s): {a.functions.map((fn) => <Code key={fn} mr={4}>{fn}</Code>)}</Text>}
              {a.mode === "injected" && a.injected && a.injected.length > 0 && (
                <Box>
                  <Text size="xs" fw={650} c="dimmed" tt="uppercase">Injected lines</Text>
                  <Code block>{a.injected.slice(0, 40).map((l) => `${l.line}: ${l.text}`).join("\n")}</Code>
                </Box>
              )}
              <Box>
                <Text size="xs" fw={650} c="dimmed" tt="uppercase">Impact</Text>
                <Text size="sm">{a.impact}</Text>
              </Box>
              <Box>
                <Text size="xs" fw={650} c="dimmed" tt="uppercase">How to fix</Text>
                <Text size="sm">{a.remediation}</Text>
              </Box>
              <Box>
                <Text size="xs" fw={650} c="dimmed" tt="uppercase">{FP_LABEL[a.false_positive.likelihood] ?? "False positive?"}</Text>
                <Text size="sm">{a.false_positive.reason}</Text>
              </Box>
              <Text size="xs" c="dimmed">Analysed {fmtDateTime(a.analysed_at)} · static analysis can over- or under-report; a person confirms before anything is changed.</Text>
            </>
          )}
        </Stack>
      </Accordion.Panel>
    </Accordion.Item>
  );
}
