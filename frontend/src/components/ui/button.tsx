'use client';

import * as React from 'react';
import { cn } from '@/lib/utils';

type ButtonVariant = 'default' | 'secondary' | 'outline' | 'ghost' | 'destructive';
type ButtonSize = 'default' | 'sm' | 'lg' | 'icon';

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  asChild?: boolean;
}

const variantClasses: Record<ButtonVariant, string> = {
  default:
    'border border-emerald-500/40 bg-primary text-primary-foreground shadow-xs hover:bg-primary/90 focus-visible:ring-ring',
  secondary:
    'border border-border bg-secondary text-secondary-foreground hover:bg-secondary/80 focus-visible:ring-ring',
  outline:
    'border border-border bg-card text-foreground hover:border-emerald-500/45 hover:bg-muted/70 focus-visible:ring-ring',
  ghost:
    'border border-transparent text-foreground hover:bg-muted focus-visible:ring-ring',
  destructive:
    'border border-rose-500/40 bg-destructive text-destructive-foreground shadow-xs hover:bg-destructive/90 focus-visible:ring-destructive',
};

const sizeClasses: Record<ButtonSize, string> = {
  default: 'min-h-9 h-auto px-4 py-2 text-sm',
  sm: 'min-h-8 h-auto px-3 py-1.5 text-xs',
  lg: 'min-h-11 h-auto px-6 py-2.5 text-sm',
  icon: 'h-9 w-9 shrink-0',
};

export function buttonClasses({
  variant = 'default',
  size = 'default',
  className,
}: {
  variant?: ButtonVariant;
  size?: ButtonSize;
  className?: string;
} = {}) {
  return cn(
    'inline-flex cursor-pointer items-center justify-center gap-2 rounded-md font-medium leading-normal whitespace-nowrap transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-offset-2 focus-visible:ring-offset-background disabled:pointer-events-none disabled:opacity-50',
    variantClasses[variant],
    sizeClasses[size],
    className
  );
}

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant = 'default', size = 'default', type = 'button', ...props }, ref) => (
    <button
      ref={ref}
      type={type}
      className={buttonClasses({ variant, size, className })}
      {...props}
    />
  )
);
Button.displayName = 'Button';
