import { Alert, Box, Group, Stack, Text } from "@mantine/core";
import { useQuery } from "@tanstack/react-query";
import { api } from "../../api/client";
import { fmtRelative } from "../../components/format";
import { type Plan, PlanResult, PlanStatus, StepStatus, Verification } from "../../components/plan";
import { Section } from "../../components/ui";

/** The engineer's remediation plan for a request, read-only for the customer. */
export function CustomerPlan({ tid, ticketId }: { tid: string; ticketId: string }) {
  const q = useQuery({ queryKey: ["ticket-plan", tid, ticketId], queryFn: () => api.get<{ plan: Plan | null }>(`/tenants/${tid}/tickets/${ticketId}/remediation-plan`) });
  const plan = q.data?.plan;
  if (!plan) return null;
  const closed = (plan.progress.done ?? 0) + (plan.progress.manual_done ?? 0) + (plan.progress.skipped ?? 0);
  return (
    <Section title="Clean-up plan" description={`${closed} of ${plan.steps.length} steps done. After the work, a new scan checks every step.`}>
      <Group gap="xs" mb="xs"><PlanStatus s={plan.status} />{plan.outcome && <PlanResult r={plan.outcome.result} />}{plan.verified_at && <Text size="xs" c="dimmed">Checked {fmtRelative(plan.verified_at)}</Text>}</Group>
      {plan.outcome && <Alert mb="sm" variant="light" color={plan.outcome.result === "verified" ? "secure" : plan.outcome.result === "partial" ? "amber" : "threat"}>{plan.outcome.summary}</Alert>}
      <Stack gap={6}>
        {plan.steps.map((s) => (
          <Group key={s.id} justify="space-between" wrap="nowrap" align="flex-start">
            <Box miw={0}>
              <Text size="sm" style={{ wordBreak: "break-all" }}>{s.title}</Text>
              {s.verification !== "pending" && s.verification_detail ? <Text size="xs" c="dimmed">{s.verification_detail}</Text> : s.blocked_reason ? <Text size="xs" c="dimmed">{s.blocked_reason}</Text> : null}
            </Box>
            <Group gap={4} wrap="nowrap"><StepStatus s={s.status} />{s.verification !== "pending" && <Verification v={s.verification} />}</Group>
          </Group>
        ))}
      </Stack>
    </Section>
  );
}
