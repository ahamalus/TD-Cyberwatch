import { Alert, Badge, Box, Button, Checkbox, Grid, Group, Modal, SegmentedControl, Stack, Text, Textarea, Title } from "@mantine/core";
import { notifications } from "@mantine/notifications";
import { IconShieldCheck } from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { lazy, Suspense, useState } from "react";
import { useCan, useTenantId } from "../../api/auth";
import { api, errorMessage } from "../../api/client";
import { fmtDate } from "../../components/format";
import { Section } from "../../components/ui";

const ScoreHistory = lazy(() => import("../../components/charts").then((m) => ({ default: m.ScoreHistory })));

interface Component {
  key: string;
  label: string;
  deduction: number;
  cap: number;
  items: string[];
  detail: string;
}

interface Check {
  key: string;
  label: string;
  status: "pass" | "fail" | "missing" | "not_checked" | "pending" | "not_applicable";
  detail: string;
}

export interface SecurityReport {
  score: number | null;
  grade: string | null;
  reason: string | null;
  components: Component[];
  cleaned: { status: string; label: string; detail: string };
  secured: { status: string; label: string; checks: Check[]; compromise_at: string | null; attestations: { kind: string; label: string; attested_at: string; attester_role: string }[] };
  history: { day: string; score: number | null }[];
  trend_7d: number | null;
  executive_summary: string;
  technical_summary: string[];
}

const GRADE_COLOR: Record<string, string> = { A: "secure", B: "secure", C: "amber", D: "threat", F: "threat" };
const CLEANED_COLOR: Record<string, string> = { clean: "secure", cleaned: "secure", infected: "threat", needs_review: "amber", awaiting_rescan: "info", not_verified: "gray" };
const SECURED_COLOR: Record<string, string> = { secured: "secure", not_verified: "amber", not_secured: "threat" };
const CHECK: Record<string, { color: string; label: string }> = {
  pass: { color: "secure", label: "Passed" },
  fail: { color: "threat", label: "Failed" },
  missing: { color: "threat", label: "Needs confirmation" },
  not_checked: { color: "gray", label: "Not checked" },
  pending: { color: "info", label: "Pending" },
  not_applicable: { color: "gray", label: "Not applicable" },
};
const KINDS: [string, string][] = [
  ["wp_admin_passwords", "WordPress administrator passwords reset"],
  ["hosting_password", "Hosting / cPanel password changed"],
  ["ftp_passwords", "FTP / SFTP passwords changed"],
  ["database_password", "Database password changed (and wp-config.php updated)"],
  ["wp_salts", "WordPress security keys and salts replaced"],
  ["entry_point", "Entry point identified and closed"],
];

export function SecurityPosture({ websiteId }: { websiteId: string }) {
  const tid = useTenantId();
  const can = useCan();
  const [view, setView] = useState("executive");
  const [attesting, setAttesting] = useState(false);
  const q = useQuery({ queryKey: ["security", tid, websiteId], queryFn: () => api.get<SecurityReport>(`/tenants/${tid}/websites/${websiteId}/security`) });
  if (!q.data) return null;
  const d = q.data;
  const needsConfirmation = d.secured.checks.some((c) => c.status === "missing");
  return (
    <Section
      title="Security"
      description="Score from what CyberWatch found (malware, ways back in, software, incidents, availability). Cleaned and secured are separate: a cleaned site is only secured when the ways back in are closed."
      actions={<SegmentedControl size="xs" value={view} onChange={setView} data={[{ value: "executive", label: "Summary" }, { value: "technical", label: "Technical" }]} aria-label="Detail level" />}
    >
      <Grid>
        <Grid.Col span={{ base: 12, sm: 4 }}>
          <Group gap="sm" align="flex-end">
            <Title order={2} aria-label={d.score === null ? "No score yet" : `Security score ${d.score} out of 100`}>{d.score ?? "–"}</Title>
            <Text size="sm" c="dimmed" mb={4}>/ 100</Text>
            {d.grade && <Badge size="lg" color={GRADE_COLOR[d.grade]} mb={4}>Grade {d.grade}</Badge>}
          </Group>
          {d.trend_7d ? <Text size="xs" c={d.trend_7d > 0 ? "secure.7" : "threat.7"}>{d.trend_7d > 0 ? "▲" : "▼"} {Math.abs(d.trend_7d)} points in 7 days</Text> : null}
          {d.reason && <Text size="xs" c="dimmed">{d.reason}</Text>}
          <Stack gap={6} mt="sm">
            <Group gap={6}><Text size="sm" fw={600} w={70}>Malware</Text><Badge color={CLEANED_COLOR[d.cleaned.status] ?? "gray"} styles={{ root: { textTransform: "none" } }}>{d.cleaned.label}</Badge></Group>
            <Group gap={6} wrap="nowrap" align="flex-start"><Text size="sm" fw={600} w={70}>Secured</Text><Badge color={SECURED_COLOR[d.secured.status] ?? "gray"} styles={{ root: { textTransform: "none", whiteSpace: "normal", height: "auto" } }}>{d.secured.status === "secured" ? "Secured" : d.secured.status === "not_verified" ? "Not verified" : "Not secured"}</Badge></Group>
          </Stack>
        </Grid.Col>
        <Grid.Col span={{ base: 12, sm: 8 }}>
          {view === "executive" ? (
            <Text size="sm">{d.executive_summary}</Text>
          ) : d.technical_summary.length ? (
            <Stack gap={2}>{d.technical_summary.map((l) => <Text key={l} size="xs" className="cw-mono">{l}</Text>)}</Stack>
          ) : (
            <Text size="sm">No deductions.</Text>
          )}
          <Box mt="sm"><Suspense fallback={null}><ScoreHistory data={d.history} /></Suspense></Box>
        </Grid.Col>
      </Grid>
      <Text size="sm" fw={600} mt="md" mb={4}>{d.secured.label}</Text>
      <Stack gap={4}>
        {d.secured.checks.map((c) => (
          <Group key={c.key} justify="space-between" wrap="nowrap" align="flex-start">
            <Box><Text size="sm">{c.label}</Text><Text size="xs" c="dimmed">{c.detail}</Text></Box>
            <Badge variant="light" color={CHECK[c.status].color} styles={{ root: { textTransform: "none", flexShrink: 0 } }}>{CHECK[c.status].label}</Badge>
          </Group>
        ))}
      </Stack>
      {needsConfirmation && can("websites:manage") && (
        <Alert mt="md" color="amber" variant="light" icon={<IconShieldCheck />} title="Confirm the clean-up steps">
          <Text size="sm">After a compromise, passwords and keys must be changed and the way in found. CyberWatch cannot see these, so a person confirms them{d.secured.compromise_at ? ` (after ${fmtDate(d.secured.compromise_at)})` : ""}.</Text>
          <Button mt="xs" size="xs" onClick={() => setAttesting(true)}>Confirm steps done</Button>
        </Alert>
      )}
      <AttestModal opened={attesting} onClose={() => setAttesting(false)} websiteId={websiteId} />
    </Section>
  );
}

function AttestModal({ opened, onClose, websiteId }: { opened: boolean; onClose: () => void; websiteId: string }) {
  const tid = useTenantId();
  const qc = useQueryClient();
  const [kinds, setKinds] = useState<string[]>([]);
  const [note, setNote] = useState("");
  const [confirm, setConfirm] = useState(false);
  const save = useMutation({
    mutationFn: () => api.post(`/tenants/${tid}/websites/${websiteId}/attestations`, { kinds, note, confirm }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["security", tid, websiteId] });
      notifications.show({ color: "cyber", title: "Recorded", message: "The confirmation is recorded with your name and today's date." });
      setKinds([]);
      setNote("");
      setConfirm(false);
      onClose();
    },
    onError: (e) => notifications.show({ color: "threat", title: "Not recorded", message: errorMessage(e) }),
  });
  return (
    <Modal opened={opened} onClose={onClose} title="Confirm clean-up steps">
      <Checkbox.Group value={kinds} onChange={setKinds} label="Which of these have been done?">
        <Stack gap={6} mt="xs">{KINDS.map(([k, l]) => <Checkbox key={k} value={k} label={l} />)}</Stack>
      </Checkbox.Group>
      <Textarea mt="md" label="Note (optional)" placeholder="Who did it, ticket number..." value={note} onChange={(e) => setNote(e.currentTarget.value)} maxLength={1000} />
      <Checkbox mt="md" checked={confirm} onChange={(e) => setConfirm(e.currentTarget.checked)} label="I confirm the selected steps were completed." />
      <Group justify="flex-end" mt="md">
        <Button variant="default" onClick={onClose}>Cancel</Button>
        <Button disabled={!kinds.length || !confirm} loading={save.isPending} onClick={() => save.mutate()}>Record</Button>
      </Group>
    </Modal>
  );
}
