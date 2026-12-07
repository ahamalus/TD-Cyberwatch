/** Result of an entry-point investigation (services/investigation.py): explanations, timeline around each file,
 * attacker addresses, software. Shared by the service desk and the Investigation Centre. */
import { Alert, Badge, Box, Card, Group, Stack, Text } from "@mantine/core";
import type { ReactNode } from "react";
import { fmtRelative } from "./format";

/* eslint-disable @typescript-eslint/no-explicit-any */

const CONF_COLOR: Record<string, string> = { high: "threat", medium: "amber", low: "gray" };
const t2 = (v?: string | null) => (v ? new Date(v).toISOString().slice(0, 19).replace("T", " ") + " UTC" : "—");

export function InvestigationResultView({ inv, action }: { inv: any; action?: ReactNode }) {
  const r = inv?.result ?? {};
  return (
    <Stack gap="md">
      <Text size="xs" c="dimmed">Run {fmtRelative(inv.finished_at)} · {r.logs?.requests ?? 0} requests read{r.logs?.from ? `, ${t2(r.logs.from)} to ${t2(r.logs.to)}` : ""}</Text>
      {(r.notes ?? []).map((n: string) => <Alert key={n} color="gray" variant="light">{n}</Alert>)}
      {(r.log_files ?? []).length > 0 && (
        <Box>
          <Text fw={700} size="sm" mb={2}>Log files</Text>
          {r.log_files.map((f: any) => (
            <Text key={f.file} size="xs" className="cw-mono" c={f.error ? "var(--mantine-color-threat-text)" : undefined} style={{ wordBreak: "break-all" }}>
              {f.file}: {f.error ? `not read (${f.error})` : `${f.requests} requests`}
            </Text>
          ))}
        </Box>
      )}
      <Box>
        <Group justify="space-between" mb={4}>
          <Text fw={700} size="sm">Most likely explanations</Text>
          {action}
        </Group>
        {(r.hypotheses ?? []).length === 0 ? <Text size="sm" c="dimmed">No explanation found in the evidence available.</Text> : (
          <Stack gap="xs">
            {r.hypotheses.map((h: any, i: number) => (
              <Card key={i} p="xs" shadow="none" withBorder>
                <Group gap={6}><Badge size="xs" color={CONF_COLOR[h.confidence]}>{h.confidence}</Badge><Text size="sm" fw={600}>{h.title}</Text></Group>
                <Text size="xs" mt={4}>{h.detail}</Text>
                <Text size="xs" c="dimmed" className="cw-mono">{h.file}</Text>
                {h.evidence.map((e: any, j: number) => <Text key={j} size="xs" className="cw-mono" style={{ wordBreak: "break-all" }}>{t2(e.at)} {e.ip} {e.method} {e.path} → {e.status}</Text>)}
              </Card>
            ))}
          </Stack>
        )}
      </Box>
      {(r.pivots ?? []).length > 0 && (
        <Box>
          <Text fw={700} size="sm" mb={4}>Timeline around each file</Text>
          <Stack gap="xs">
            {r.pivots.map((p: any) => (
              <Card key={p.path} p="xs" shadow="none" withBorder>
                <Text size="sm" className="cw-mono" style={{ wordBreak: "break-all" }}>{p.path}</Text>
                <Text size="xs" c="dimmed">Appeared {t2(p.time)} ({p.time_source}) · {p.reasons.join("; ")}{p.logs_cover_time ? "" : " · no logs for that time"}</Text>
                {p.used_by.length > 0 && <Text size="xs" mt={4}>Used by: {p.used_by.map((u: any) => `${u.ip} (${u.requests}×, first ${t2(u.first)})`).join(", ")}</Text>}
                {p.window.length > 0 && (
                  <Box mt={4}>
                    <Text size="xs" fw={600}>Requests from 30 min before to 5 min after{p.window_total > p.window.length ? ` (first ${p.window.length} of ${p.window_total})` : ""}:</Text>
                    {p.window.map((e: any, j: number) => (
                      <Text key={j} size="xs" className="cw-mono" fw={e.attacker_ip ? 700 : undefined} c={e.attacker_ip ? "var(--mantine-color-threat-text)" : undefined} style={{ wordBreak: "break-all" }}>
                        {t2(e.at)} {e.ip} {e.method} {e.path}{e.query ? `?${e.query}` : ""} → {e.status}
                      </Text>
                    ))}
                  </Box>
                )}
              </Card>
            ))}
          </Stack>
        </Box>
      )}
      {(r.attacker_ips ?? []).length > 0 && (
        <Box>
          <Text fw={700} size="sm" mb={4}>Addresses that used the files</Text>
          <Stack gap="xs">
            {r.attacker_ips.map((a: any) => (
              <Card key={a.ip} p="xs" shadow="none" withBorder>
                <Text size="sm" fw={600}>{a.ip}</Text>
                <Text size="xs" c="dimmed">{a.requests} requests · first {t2(a.first_seen)} · last {t2(a.last_seen)} · {a.logins} login attempt(s) · {a.agents.join(" | ")}</Text>
                <Text size="xs" fw={600} mt={4}>First requests (often the way in):</Text>
                {a.first_requests.slice(0, 10).map((e: any, j: number) => <Text key={j} size="xs" className="cw-mono" style={{ wordBreak: "break-all" }}>{t2(e.at)} {e.method} {e.path} → {e.status}</Text>)}
              </Card>
            ))}
          </Stack>
        </Box>
      )}
      {(r.software ?? []).length > 0 && (
        <Box>
          <Text fw={700} size="sm" mb={4}>WordPress and plugins</Text>
          <Stack gap={4}>
            {r.software.map((sw: any) => (
              <Box key={`${sw.root}${sw.slug}`}>
                <Group gap={6}>
                  <Text size="sm">{sw.name || sw.slug} {sw.version ?? "?"}{sw.root ? ` (${sw.root})` : ""}</Text>
                  {(sw.vulnerability_count ?? sw.vulnerabilities.length) > 0 ? <Badge size="xs" color="threat">{sw.vulnerability_count ?? sw.vulnerabilities.length} known vulnerabilit{(sw.vulnerability_count ?? sw.vulnerabilities.length) === 1 ? "y" : "ies"}</Badge>
                    : sw.outdated ? <Badge size="xs" color="amber">Outdated: {sw.latest} available</Badge>
                    : sw.latest ? <Badge size="xs" color="secure" variant="light">Up to date</Badge> : <Badge size="xs" color="gray" variant="light">Latest unknown</Badge>}
                  {sw.vulnerabilities.some((v: any) => v.needs_verification) && <Badge size="xs" color="amber" variant="light">{sw.vulnerabilities.filter((v: any) => v.needs_verification).length} to verify</Badge>}
                  {sw.recommended_version && sw.vulnerabilities.length > 0 && <Text size="xs" c="dimmed">update to {sw.recommended_version}</Text>}
                </Group>
                {sw.vulnerabilities.slice(0, 3).map((v: any) => <Text key={v.id} size="xs" c="dimmed">{v.cve ?? v.id} · CVSS {v.cvss ?? "?"} · {v.title}{v.fix_version ? ` (fixed in ${v.fix_version} for this version)` : v.fix_version === null && v.patched_versions?.length === 0 ? " (no fix published)" : v.patched_versions?.length ? ` (fixed in ${v.patched_versions.slice(0, 3).join(", ")})` : ""}{v.needs_verification ? " · needs verification" : ""}{v.possible_duplicate ? " · possible duplicate" : ""}</Text>)}
                {sw.vulnerabilities.length > 3 && <Text size="xs" c="dimmed">Showing the 3 most serious of {sw.vulnerabilities.length}; all are on the website's Software & vulnerabilities tab.</Text>}
              </Box>
            ))}
          </Stack>
        </Box>
      )}
    </Stack>
  );
}
