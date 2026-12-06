import * as React from "react";
import { cn } from "../../lib/utils";

type Variant = "default" | "secondary" | "outline";

const variantClasses: Record<Variant, string> = {
  default: "bg-[var(--text-primary)] text-[color:var(--surface-canvas)] hover:bg-[var(--text-secondary)]",
  secondary: "bg-[var(--surface-elevated)] text-[color:var(--text-primary)] hover:border-[var(--focus-ring)] border border-[var(--border-strong)]",
  outline: "border border-[var(--border-strong)] bg-transparent text-[color:var(--text-secondary)] hover:bg-[var(--surface-elevated)]",
};

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant;
}

export function Button({ className, variant = "default", type = "button", ...props }: ButtonProps) {
  return (
    <button
      type={type}
      className={cn(
        "inline-flex items-center justify-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 focus-visible:ring-offset-2 focus-visible:ring-offset-zinc-950 disabled:pointer-events-none disabled:opacity-50 cursor-pointer",
        variantClasses[variant],
        className,
      )}
      {...props}
    />
  );
}
