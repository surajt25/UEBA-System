import type { ButtonHTMLAttributes, ReactNode } from "react";
import { AlertCircle, ChevronLeft, ChevronRight, Inbox, Loader2 } from "lucide-react";

export const CHART_COLORS = {
  grid: "#232B36",
  axis: "#687586",
  tooltipBg: "#151B23",
  tooltipBorder: "#28313D",
  accent: "#5B9E9A",
  info: "#6D8FA8",
  success: "#4EA87E",
  warning: "#C89A4B",
  critical: "#C95D5D",
  muted: "#536071",
  slateBar: "#475569",
};

export const CHART_TOOLTIP_STYLE = {
  backgroundColor: "#151B23",
  borderColor: "#28313D",
  fontSize: "11px",
  color: "#E2E8F0",
};

export const CHART_BAR_CURSOR = { fill: "rgba(91, 158, 154, 0.08)" };

export function Card({
  children,
  className = "",
}: {
  children: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={`rounded-md bg-[#151B23] border border-[#28313D] ${className}`}
    >
      {children}
    </div>
  );
}

export function CardHeader({
  title,
  subtitle,
  action,
  icon,
}: {
  title: string;
  subtitle?: string;
  action?: ReactNode;
  icon?: ReactNode;
}) {
  return (
    <div className="px-4 py-3 border-b border-[#28313D] flex flex-wrap items-center justify-between gap-2">
      <div className="flex items-center gap-2 min-w-0">
        {icon && <span className="text-[#5B9E9A] shrink-0">{icon}</span>}
        <div className="min-w-0">
          <h2 className="text-[13px] font-semibold text-[#E2E8F0] tracking-tight truncate">
            {title}
          </h2>
          {subtitle && (
            <p className="text-[11px] text-[#687586] truncate">{subtitle}</p>
          )}
        </div>
      </div>
      {action && <div className="flex items-center gap-2 shrink-0">{action}</div>}
    </div>
  );
}

export function KpiCard({
  label,
  value,
  subtext,
  icon,
  tone = "default",
}: {
  label: string;
  value: string | number;
  subtext?: string;
  icon?: ReactNode;
  tone?: "default" | "accent" | "warning" | "critical" | "success";
}) {
  const valueTone: Record<typeof tone, string> = {
    default: "text-[#E2E8F0]",
    accent: "text-[#5B9E9A]",
    warning: "text-[#C89A4B]",
    critical: "text-[#C95D5D]",
    success: "text-[#4EA87E]",
  };
  return (
    <div className="px-4 py-3.5 rounded-md bg-[#151B23] border border-[#28313D] flex items-start justify-between gap-3">
      <div className="min-w-0">
        <p className="text-[11px] font-medium text-[#929EAD] uppercase tracking-wider truncate">
          {label}
        </p>
        <p className={`text-xl font-semibold tabular-nums mt-1 ${valueTone[tone]}`}>
          {value}
        </p>
        {subtext && (
          <p className="text-[11px] text-[#687586] mt-0.5 truncate" title={subtext}>
            {subtext}
          </p>
        )}
      </div>
      {icon && (
        <div className="p-2 rounded bg-[#1A222C] border border-[#28313D] text-[#929EAD] shrink-0">
          {icon}
        </div>
      )}
    </div>
  );
}

type ButtonVariant = "primary" | "secondary" | "danger" | "ghost";

export function Button({
  variant = "secondary",
  size = "sm",
  className = "",
  children,
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: ButtonVariant;
  size?: "xs" | "sm" | "md";
}) {
  const variants: Record<ButtonVariant, string> = {
    primary:
      "bg-[#5B9E9A] hover:bg-[#6EB2AE] text-[#0D1117] font-semibold border border-[#5B9E9A]",
    secondary:
      "bg-[#1A222C] hover:bg-[#222C38] text-[#E2E8F0] font-medium border border-[#28313D]",
    danger:
      "bg-[#2A181B] hover:bg-[#3A2024] text-[#E59898] font-medium border border-[#5D2E32]",
    ghost:
      "bg-transparent hover:bg-[#1A222C] text-[#929EAD] hover:text-[#E2E8F0] border border-transparent",
  };
  const sizes: Record<"xs" | "sm" | "md", string> = {
    xs: "px-2 py-1 text-[11px]",
    sm: "px-3 py-1.5 text-xs",
    md: "px-4 py-2 text-xs",
  };
  return (
    <button
      {...props}
      className={`inline-flex items-center justify-center gap-1.5 rounded transition-colors focus:outline-none focus-visible:ring-1 focus-visible:ring-[#5B9E9A] disabled:opacity-45 disabled:cursor-not-allowed ${variants[variant]} ${sizes[size]} ${className}`}
    >
      {children}
    </button>
  );
}

export const INPUT_CLS =
  "px-2.5 py-1.5 rounded bg-[#0D1117] border border-[#28313D] text-xs text-[#E2E8F0] placeholder-[#687586] focus:outline-none focus:border-[#5B9E9A]";

export const SELECT_CLS =
  "px-2.5 py-1.5 rounded bg-[#0D1117] border border-[#28313D] text-xs text-[#E2E8F0] focus:outline-none focus:border-[#5B9E9A]";

export function ErrorBanner({
  message,
  onDismiss,
}: {
  message: string;
  onDismiss?: () => void;
}) {
  return (
    <div
      role="alert"
      className="px-3.5 py-2.5 rounded-md bg-[#241618] border border-[#5D2E32] text-xs text-[#E8B2B2] flex items-center justify-between gap-3"
    >
      <div className="flex items-center gap-2 min-w-0">
        <AlertCircle className="w-4 h-4 text-[#C95D5D] shrink-0" />
        <span className="break-words">{message}</span>
      </div>
      {onDismiss && (
        <button
          type="button"
          onClick={onDismiss}
          className="text-[11px] text-[#929EAD] hover:text-[#E2E8F0] shrink-0"
        >
          Dismiss
        </button>
      )}
    </div>
  );
}

export function EmptyState({
  title,
  description,
  icon,
}: {
  title: string;
  description?: string;
  icon?: ReactNode;
}) {
  return (
    <div className="px-6 py-10 text-center flex flex-col items-center justify-center gap-1.5">
      <div className="text-[#687586] mb-1">
        {icon ?? <Inbox className="w-6 h-6" />}
      </div>
      <p className="text-xs font-medium text-[#E2E8F0]">{title}</p>
      {description && (
        <p className="text-[11px] text-[#687586] max-w-md">{description}</p>
      )}
    </div>
  );
}

export function LoadingBlock({ label = "Loading..." }: { label?: string }) {
  return (
    <div className="px-6 py-8 flex items-center justify-center gap-2 text-xs text-[#929EAD]">
      <Loader2 className="w-4 h-4 animate-spin text-[#5B9E9A]" />
      <span>{label}</span>
    </div>
  );
}

export function PaginationBar({
  page,
  totalItems,
  pageSize,
  onPageChange,
}: {
  page: number;
  totalItems: number;
  pageSize: number;
  onPageChange: (nextPage: number) => void;
}) {
  const totalPages = Math.max(1, Math.ceil(totalItems / pageSize));
  if (totalItems <= pageSize) return null;
  const start = (page - 1) * pageSize + 1;
  const end = Math.min(totalItems, page * pageSize);

  return (
    <div className="px-4 py-2 border-t border-[#28313D] bg-[#10151C] flex items-center justify-between text-[11px] text-[#929EAD] tabular-nums">
      <span>
        Showing {start}–{end} of {totalItems}
      </span>
      <div className="flex items-center gap-1.5">
        <Button
          type="button"
          variant="ghost"
          size="xs"
          disabled={page <= 1}
          onClick={() => onPageChange(page - 1)}
          aria-label="Previous page"
        >
          <ChevronLeft className="w-3.5 h-3.5" />
          Prev
        </Button>
        <span className="px-1.5 text-[#E2E8F0]">
          {page} / {totalPages}
        </span>
        <Button
          type="button"
          variant="ghost"
          size="xs"
          disabled={page >= totalPages}
          onClick={() => onPageChange(page + 1)}
          aria-label="Next page"
        >
          Next
          <ChevronRight className="w-3.5 h-3.5" />
        </Button>
      </div>
    </div>
  );
}
