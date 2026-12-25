import { type ClassValue, clsx } from 'clsx';
import { twMerge } from 'tailwind-merge';

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatDateTime(iso: string | Date): string {
  const date = typeof iso === 'string' ? new Date(iso) : iso;
  if (Number.isNaN(date.getTime())) return '—';
  return new Intl.DateTimeFormat(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  }).format(date);
}

export function formatRelativeTime(iso: string): string {
  const target = new Date(iso).getTime();
  const diffMs = target - Date.now();
  const absMin = Math.round(Math.abs(diffMs) / 60_000);
  if (diffMs <= 0) return 'Expired';
  if (absMin < 60) return `${absMin}m left`;
  const absHr = Math.round(absMin / 60);
  if (absHr < 48) return `${absHr}h left`;
  return `${Math.round(absHr / 24)}d left`;
}
