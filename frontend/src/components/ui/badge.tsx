import * as React from 'react';
import { cn } from '@/lib/utils';

type BadgeVariant = 'default' | 'secondary' | 'success' | 'warning' | 'destructive' | 'outline';

const badgeVariants: Record<BadgeVariant, string> = {
  default:
    'border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-500/12 dark:text-emerald-300',
  secondary:
    'border-border bg-secondary text-secondary-foreground',
  success:
    'border-emerald-500/35 bg-emerald-50 text-emerald-800 dark:border-emerald-500/30 dark:bg-emerald-950/60 dark:text-emerald-300',
  warning:
    'border-amber-500/35 bg-amber-50 text-amber-800 dark:border-amber-500/35 dark:bg-amber-950/60 dark:text-amber-300',
  destructive:
    'border-rose-500/35 bg-rose-50 text-rose-800 dark:border-rose-500/35 dark:bg-rose-950/60 dark:text-rose-300',
  outline:
    'border-border bg-background/60 text-foreground',
};

export interface BadgeProps extends React.HTMLAttributes<HTMLSpanElement> {
  variant?: BadgeVariant;
}

export function Badge({ className, variant = 'default', ...props }: BadgeProps) {
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1 rounded border px-2 py-0.5 font-mono text-[11px] font-medium leading-normal whitespace-nowrap',
        badgeVariants[variant],
        className
      )}
      {...props}
    />
  );
}
