import * as React from "react";
import { cn } from "../../lib/utils";

type Variant = "default" | "secondary" | "outline" | "success";

const variantClasses: Record<Variant, string> = {
  default: "bg-zinc-100 text-zinc-900 border-transparent",
  secondary: "bg-zinc-800 text-zinc-200 border-zinc-700",
  outline: "text-zinc-300 border-zinc-700 bg-transparent",
  success: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
};

export interface BadgeProps extends React.HTMLAttributes<HTMLSpanElement> {
  variant?: Variant;
}

export function Badge({ className, variant = "default", ...props }: BadgeProps) {
  return (
    <span
      className={cn(
        "inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-medium",
        variantClasses[variant],
        className,
      )}
      {...props}
    />
  );
}
