/** Small shared pieces for security posture: grade badge, cleaned/secured badges, recommendation list. */
import { Anchor, Badge, Box, Group, Stack, Text } from "@mantine/core";
import { Link } from "react-router-dom";
import type { Recommendation } from "../api/types";

const GRADE_COLOR: Record<string, string> = { A: "secure", B: "secure", C: "amber", D: "threat", F: "threat" };
const CLEANED: Record<string, [string, string]> = {
  clean: ["secure", "Clean"], cleaned: ["secure", "Cleaned"], infected: ["threat", "Infected"], needs_review: ["amber", "Needs review"],
  awaiting_rescan: ["info", "Awaiting scan"], not_verified: ["gray", "Not verified"],
};
const SECURED: Record<string, [string, string]> = { secured: ["secure", "Secured"], not_verified: ["amber", "Not verified"], not_secured: ["threat", "Not secured"] };
const PRIORITY: Record<string, string> = { urgent: "threat", high: "amber", medium: "info", low: "gray" };
const CAN: Record<string, string> = { yes: "CyberWatch can fix this", partly: "CyberWatch can help", no: "Your team or host" };

const style = { root: { textTransform: "none" as const, flexShrink: 0 } };

export function GradeBadge({ grade, score }: { grade: string | null; score?: number | null }) {
  if (!grade) return <Badge color="gray" variant="light" styles={style}>No score yet</Badge>;
  return <Badge color={GRADE_COLOR[grade]} styles={style} aria-label={`Grade ${grade}${score != null ? `, score ${score} of 100` : ""}`}>{grade}{score != null ? ` · ${score}` : ""}</Badge>;
}

export function CleanedBadge({ status }: { status: string }) {
  const [c, l] = CLEANED[status] ?? ["gray", status];
  return <Badge color={c} variant="light" styles={style}>{l}</Badge>;
}

export function SecuredBadge({ status }: { status: string }) {
  const [c, l] = SECURED[status] ?? ["gray", status];
  return <Badge color={c} variant="light" styles={style}>{l}</Badge>;
}

/** Prioritised next actions; ``base`` is the tenant app root (``/app/<tid>``). */
export function RecommendationList({ items, base, showWebsite = false }: { items: Recommendation[]; base: string; showWebsite?: boolean }) {
  if (!items.length) return <Text size="sm" c="dimmed">Nothing to do right now.</Text>;
  return (
    <Stack gap="xs">
      {items.map((r, i) => (
        <Group key={`${r.website_id ?? ""}${r.title}${i}`} justify="space-between" wrap="nowrap" align="flex-start">
          <Box miw={0}>
            <Anchor component={Link} to={`${base}/${r.target}`} size="sm" fw={600}>{r.title}</Anchor>
            <Text size="xs" c="dimmed">{showWebsite && r.website ? `${r.website} · ` : ""}{r.why} {CAN[r.cyberwatch_can_fix]}.</Text>
          </Box>
          <Badge size="sm" color={PRIORITY[r.priority]} styles={style}>{r.priority}</Badge>
        </Group>
      ))}
    </Stack>
  );
}
