'use client';

import * as React from 'react';
import Link from 'next/link';
import { ArrowLeft, ChevronLeft, ChevronRight } from 'lucide-react';
import { Card } from '@/components/ui/card';
import { Button, buttonClasses } from '@/components/ui/button';
import { cn } from '@/lib/utils';

export interface PageShellProps {
  tier?: 'workspace' | 'form';
  className?: string;
  children: React.ReactNode;
}

export function PageShell({ tier = 'workspace', className, children }: PageShellProps) {
  return (
    <div data-tier={tier} className={cn('w-full space-y-5', className)}>
      {children}
    </div>
  );
}

export function BackButton({
  fallbackHref,
  label = 'Back',
  className,
}: {
  fallbackHref: string;
  label?: string;
  className?: string;
}) {
  return (
    <Link
      href={fallbackHref}
      className={buttonClasses({ variant: 'outline', className: cn('mt-0.5 shrink-0', className) })}
    >
      <ArrowLeft className="h-4 w-4" />
      <span>{label}</span>
    </Link>
  );
}

export interface PageHeaderProps {
  title: React.ReactNode;
  subtitle?: React.ReactNode;
  backHref?: string;
  backLabel?: string;
  icon?: React.ReactNode;
  badges?: React.ReactNode;
  actions?: React.ReactNode;
  monoTitle?: boolean;
  className?: string;
}

export function PageHeader({
  title,
  subtitle,
  backHref,
  backLabel,
  icon,
  badges,
  actions,
  monoTitle,
  className,
}: PageHeaderProps) {
  return (
    <div
      className={cn(
        'flex flex-col justify-between gap-3 sm:flex-row sm:items-center',
        className
      )}
    >
      <div className="flex min-w-0 items-start gap-3">
        {backHref && <BackButton fallbackHref={backHref} label={backLabel} />}
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            {icon && <span className="text-primary">{icon}</span>}
            <h1
              className={cn(
                'text-xl font-semibold tracking-tight text-foreground leading-snug sm:text-2xl',
                monoTitle && 'font-mono'
              )}
            >
              {title}
            </h1>
            {badges}
          </div>
          {subtitle && (
            <p className="mt-0.5 text-sm text-muted-foreground leading-snug">{subtitle}</p>
          )}
        </div>
      </div>
      {actions && (
        <div className="flex w-full flex-wrap items-center gap-2 sm:w-auto sm:justify-end">
          {actions}
        </div>
      )}
    </div>
  );
}

export function KpiGrid({
  cols = 4,
  className,
  children,
}: {
  cols?: 3 | 4 | 6;
  className?: string;
  children: React.ReactNode;
}) {
  const gridClass =
    cols === 3
      ? 'grid grid-cols-1 gap-3 sm:grid-cols-3'
      : cols === 6
      ? 'grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6'
      : 'grid grid-cols-2 gap-3 lg:grid-cols-4';
  return <div className={cn(gridClass, className)}>{children}</div>;
}

export interface KpiCardProps {
  label: string;
  value: React.ReactNode;
  meta?: React.ReactNode;
  icon?: React.ReactNode;
  badge?: React.ReactNode;
  valueClassName?: string;
  className?: string;
  onClick?: () => void;
}

export function KpiCard({
  label,
  value,
  meta,
  icon,
  badge,
  valueClassName,
  className,
  onClick,
}: KpiCardProps) {
  return (
    <Card
      onClick={onClick}
      className={cn(
        'p-3.5 sm:p-4',
        onClick && 'cursor-pointer transition-colors hover:bg-muted/30',
        className
      )}
    >
      <div className="flex items-center justify-between gap-2 text-xs font-medium text-muted-foreground leading-snug">
        <span className="truncate">{label}</span>
        {badge ?? icon}
      </div>
      <div
        className={cn(
          'mt-1.5 font-mono text-xl font-bold tracking-tight tabular-nums sm:text-2xl',
          valueClassName
        )}
      >
        {value}
      </div>
      {meta && (
        <div className="mt-1 text-[11px] text-muted-foreground leading-snug">{meta}</div>
      )}
    </Card>
  );
}

export function FilterBarCard({
  className,
  children,
}: {
  className?: string;
  children: React.ReactNode;
}) {
  return <Card className={cn('space-y-3 p-3 sm:p-4', className)}>{children}</Card>;
}

export function TableCard({
  className,
  children,
}: {
  className?: string;
  children: React.ReactNode;
}) {
  return <Card className={cn('overflow-hidden', className)}>{children}</Card>;
}

export interface PaginationBarProps {
  page: number; // 1-indexed
  pageSize: number;
  total: number;
  onPageChange: (page: number) => void;
}

export function PaginationBar({ page, pageSize, total, onPageChange }: PaginationBarProps) {
  if (total === 0) return null;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const start = (page - 1) * pageSize + 1;
  const end = Math.min(total, page * pageSize);

  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border bg-muted/20 px-4 py-2.5 text-xs text-muted-foreground">
      <span>
        Showing <strong className="font-mono text-foreground">{start}</strong>–
        <strong className="font-mono text-foreground">{end}</strong> of{' '}
        <strong className="font-mono text-foreground">{total}</strong>
      </span>
      <div className="flex items-center gap-1.5">
        <Button
          variant="outline"
          size="sm"
          disabled={page <= 1}
          onClick={() => onPageChange(page - 1)}
        >
          <ChevronLeft className="h-3.5 w-3.5" />
          Prev
        </Button>
        <span className="px-2 font-mono text-foreground">
          {page} / {totalPages}
        </span>
        <Button
          variant="outline"
          size="sm"
          disabled={page >= totalPages}
          onClick={() => onPageChange(page + 1)}
        >
          Next
          <ChevronRight className="h-3.5 w-3.5" />
        </Button>
      </div>
    </div>
  );
}
