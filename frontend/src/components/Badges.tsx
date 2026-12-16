import {
  AlertTriangle,
  HelpCircle,
  History,
  Info,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import type { AlertStatus, BehavioralActivityDataQuality, Severity } from "../types/ueba";
import { resolveDataQualityPresentation } from "./behavioralActivityState";

const SEVERITY_CLASSES: Record<Severity, string> = {
  critical: "bg-[#2A181B] text-[#E59898] border-[#613135]",
  high: "bg-[#291D16] text-[#DFAA7B] border-[#5D3F2A]",
  medium: "bg-[#262014] text-[#D8B56C] border-[#574724]",
  low: "bg-[#16222C] text-[#8BB4CE] border-[#2C4557]",
  informational: "bg-[#1A222C] text-[#929EAD] border-[#28313D]",
};

const STATUS_CLASSES: Record<AlertStatus, string> = {
  new: "bg-[#1B212E] text-[#9EB2D4] border-[#333F57]",
  open: "bg-[#262014] text-[#D8B56C] border-[#574724]",
  investigating: "bg-[#142525] text-[#7EC1BD] border-[#2C5351]",
  resolved: "bg-[#14241E] text-[#79C29F] border-[#2A4D3E]",
  false_positive: "bg-[#1A222C] text-[#929EAD] border-[#28313D]",
  closed: "bg-[#12171E] text-[#687586] border-[#232B36]",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span
      className={`inline-flex items-center px-1.5 py-0.5 text-[10px] font-semibold rounded border uppercase tracking-wider leading-none ${
        SEVERITY_CLASSES[severity] ?? SEVERITY_CLASSES.informational
      }`}
    >
      {severity}
    </span>
  );
}

export function StatusBadge({ status }: { status: AlertStatus }) {
  return (
    <span
      className={`inline-flex items-center px-1.5 py-0.5 text-[10px] font-semibold rounded border uppercase tracking-wider leading-none ${
        STATUS_CLASSES[status] ?? STATUS_CLASSES.open
      }`}
    >
      {status.replace("_", " ")}
    </span>
  );
}

export function shortHash(hash: string): string {
  return hash.length > 14 ? `${hash.slice(0, 12)}...` : hash;
}

export function entityDisplay(hash: string, displayLabel?: string): string {
  if (displayLabel && displayLabel.trim()) {
    return displayLabel;
  }
  return shortHash(hash);
}

export function formatUtcTimestamp(ts?: string | null): string {
  if (!ts) return "—";
  return ts.slice(0, 19).replace("T", " ");
}

export function IpScopeBadge({ scope }: { scope: "internal" | "external" | "unknown" }) {
  const cls =
    scope === "external"
      ? "bg-[#2A181B] text-[#E59898] border-[#613135]"
      : scope === "internal"
      ? "bg-[#142525] text-[#7EC1BD] border-[#2C5351]"
      : "bg-[#1A222C] text-[#929EAD] border-[#28313D]";
  return (
    <span
      className={`inline-flex items-center px-1.5 py-0.5 text-[10px] font-semibold rounded border uppercase tracking-wider leading-none ${cls}`}
    >
      {scope}
    </span>
  );
}

export function DataQualityBadge({
  dataQuality,
  compact = false,
}: {
  dataQuality?: BehavioralActivityDataQuality | null;
  compact?: boolean;
}) {
  const pres = resolveDataQualityPresentation(dataQuality);
  const Icon =
    pres.tone === "verified"
      ? ShieldCheck
      : pres.tone === "origin"
      ? Info
      : pres.tone === "partial"
      ? AlertTriangle
      : pres.tone === "legacy"
      ? History
      : pres.tone === "invalid"
      ? ShieldAlert
      : HelpCircle;

  return (
    <span
      role="status"
      aria-label={pres.ariaLabel}
      title={pres.description}
      className={`inline-flex items-center gap-1 px-1.5 py-0.5 text-[10px] font-medium rounded border tracking-tight leading-none ${pres.badgeClass}`}
    >
      <Icon className="w-3 h-3 shrink-0" aria-hidden="true" />
      <span>{compact ? pres.label : pres.label}</span>
    </span>
  );
}
