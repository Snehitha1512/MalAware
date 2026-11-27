import { CircleCheck, CircleDashed, CircleX, Clock3 } from "lucide-react";
import type { ScanStatus, Verdict } from "../data/types";

export function DemoTag() {
  return <span className="demo-tag">Demo data</span>;
}

export function ScanStatusBadge({ status }: { status: ScanStatus }) {
  const Icon =
    status === "Completed"
      ? CircleCheck
      : status === "Failed"
        ? CircleX
        : status === "Running"
          ? CircleDashed
          : Clock3;
  return (
    <span className={`status-badge status-${status.toLowerCase()}`}>
      <Icon size={13} />
      {status}
    </span>
  );
}

export function ThreatBadge({ verdict }: { verdict: Verdict }) {
  return <span className={`threat-badge threat-${verdict.toLowerCase()}`}>{verdict}</span>;
}
