import { Badge, Box, Code, Group, List, SegmentedControl, Stack, Text } from "@mantine/core";
import { useState } from "react";
import type { ThreatExplanation } from "../../api/types";
import { Section } from "../../components/ui";

const CAN: Record<string, { color: string; label: string }> = {
  yes: { color: "secure", label: "CyberWatch can fix this" },
  partly: { color: "amber", label: "CyberWatch can fix part of this" },
  no: { color: "gray", label: "Fixed by your team or host" },
};
const URGENCY: Record<string, string> = { immediate: "threat", this_week: "amber", routine: "gray" };

function Label({ children }: { children: string }) {
  return <Text size="xs" fw={650} c="dimmed" tt="uppercase">{children}</Text>;
}

/** What / where / why / fix / can-we-fix / verify, for administrators, or in business terms for managers. */
export function IncidentExplanation({ e }: { e: ThreatExplanation }) {
  const [view, setView] = useState("technical");
  const t = e.technical;
  const x = e.executive;
  const can = CAN[t.can_we_fix.answer];
  return (
    <Section
      title="Explanation"
      actions={<SegmentedControl size="xs" value={view} onChange={setView} data={[{ value: "technical", label: "Technical" }, { value: "executive", label: "Executive" }]} aria-label="Explanation for" />}
    >
      {view === "technical" ? (
        <Stack gap="sm">
          <Box><Label>What</Label><Text size="sm">{t.what}</Text></Box>
          {t.where.length > 0 && <Box><Label>Where</Label><Stack gap={2}>{t.where.map((w) => <Code key={w}>{w}</Code>)}</Stack></Box>}
          <Box><Label>Why it matters</Label><Text size="sm">{t.why}</Text></Box>
          <Box><Label>How to fix</Label><List size="sm" type="ordered">{t.fix.map((f) => <List.Item key={f}>{f}</List.Item>)}</List></Box>
          <Box>
            <Label>Can CyberWatch fix it?</Label>
            <Group gap="xs" mt={2}><Badge color={can.color} variant="light" styles={{ root: { textTransform: "none" } }}>{can.label}</Badge></Group>
            <Text size="sm" mt={4}>{t.can_we_fix.how}</Text>
          </Box>
          <Box><Label>How the fix is verified</Label><Text size="sm">{t.verify}</Text></Box>
        </Stack>
      ) : (
        <Stack gap="sm">
          <Group gap="xs"><Text fw={650}>{x.headline}</Text><Badge color={URGENCY[x.urgency]} styles={{ root: { textTransform: "none" } }}>{x.urgency_text}</Badge></Group>
          <Box><Label>Business impact</Label><Text size="sm">{x.business_impact}</Text></Box>
          <Box><Label>Decision needed</Label><Text size="sm">{x.action_needed}</Text></Box>
          <Text size="xs" c="dimmed">{x.confidence}</Text>
        </Stack>
      )}
    </Section>
  );
}
