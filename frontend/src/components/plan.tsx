/** Shared pieces of the remediation plan views (engineer, Remediation Centre, customer). */
import { Badge } from "@mantine/core";

export interface PlanStep {
  id: string;
  position: number;
  kind: string;
  action: string;
  automated: boolean;
  path: string | null;
  title: string;
  reason: string;
  blocked_reason: string | null;
  status: "pending" | "done" | "failed" | "manual_done" | "skipped" | "blocked";
  error: string | null;
  note: string | null;
  done_at: string | null;
  verification: "pending" | "verified" | "still_present" | "reappeared" | "not_verifiable";
  verification_detail: string | null;
  quarantine_location: string | null;
  action_id?: string | null;
  can_undo?: boolean;
}

export interface Plan {
  id: string;
  status: string;
  created_at: string;
  verification_requested_at: string | null;
  verified_at: string | null;
  outcome: { result: "verified" | "partial" | "failed"; summary: string; counts: Record<string, number>; cleaned: string; secured: string; score: number | null } | null;
  progress: Record<string, number>;
  steps: PlanStep[];
  automated_pending: number;
}

const STEP: Record<string, [string, string]> = {
  pending: ["gray", "To do"], done: ["secure", "Done"], failed: ["threat", "Failed"], manual_done: ["secure", "Done by hand"],
  skipped: ["gray", "Skipped"], blocked: ["amber", "Blocked"],
};
const VERIFY: Record<string, [string, string]> = {
  pending: ["gray", "Not verified yet"], verified: ["secure", "Verified"], still_present: ["threat", "Still present"],
  reappeared: ["threat", "Came back"], not_verifiable: ["gray", "Cannot be verified"],
};
const PLAN: Record<string, [string, string]> = {
  draft: ["gray", "Planned"], in_progress: ["info", "In progress"], verifying: ["info", "Verifying"], verified: ["secure", "Verified"],
  needs_attention: ["threat", "Needs attention"], cancelled: ["gray", "Replaced"],
};
const RESULT: Record<string, [string, string]> = { verified: ["secure", "Verified clean"], partial: ["amber", "Partly verified"], failed: ["threat", "Problems remain"] };

function B({ spec }: { spec: [string, string] | undefined }) {
  const [color, label] = spec ?? ["gray", "?"];
  return <Badge size="sm" color={color} variant="light" styles={{ root: { textTransform: "none", flexShrink: 0 } }}>{label}</Badge>;
}

export const StepStatus = ({ s }: { s: string }) => <B spec={STEP[s]} />;
export const Verification = ({ v }: { v: string }) => <B spec={VERIFY[v]} />;
export const PlanStatus = ({ s }: { s: string }) => <B spec={PLAN[s]} />;
export const PlanResult = ({ r }: { r: string }) => <B spec={RESULT[r]} />;
