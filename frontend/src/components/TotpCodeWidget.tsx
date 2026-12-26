'use client';

import * as React from 'react';
import { Copy, Check, Eye, EyeOff, Trash2, Lock } from 'lucide-react';
import { useToast } from '@/components/ui/toast';
import { generateTotpCode, type GeneratedTotpResult } from '@/lib/totpClient';
import { CLIPBOARD_CLEAR_MS, copySecretWithAutoClear } from '@/lib/security';
import type { VaultTotpConfig } from '@/lib/types';
import { cn } from '@/lib/utils';

function CountdownRing({
  progress,
  size = 22,
  stroke = 3,
  urgent,
  warn,
}: {
  progress: number;
  size?: number;
  stroke?: number;
  urgent: boolean;
  warn: boolean;
}) {
  const radius = (size - stroke) / 2;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference * (1 - Math.max(0, Math.min(1, progress)));
  const strokeColor = urgent
    ? 'stroke-rose-500'
    : warn
    ? 'stroke-amber-500'
    : 'stroke-cyan-500 dark:stroke-cyan-400';

  return (
    <svg width={size} height={size} className="-rotate-90 shrink-0" aria-hidden="true">
      <circle
        cx={size / 2}
        cy={size / 2}
        r={radius}
        fill="none"
        strokeWidth={stroke}
        className="stroke-muted"
      />
      <circle
        cx={size / 2}
        cy={size / 2}
        r={radius}
        fill="none"
        strokeWidth={stroke}
        strokeLinecap="round"
        strokeDasharray={circumference}
        strokeDashoffset={offset}
        className={cn('transition-[stroke-dashoffset] duration-700 ease-linear', strokeColor)}
      />
    </svg>
  );
}

export function TotpCodeWidget({
  config,
  masked = false,
  compact = false,
  allowCopyWhenMasked = false,
  allowEyeToggle = true,
  onRequestUnlock,
  onRemove,
  onEdit,
  label = '2FA Code',
}: {
  config: VaultTotpConfig;
  masked?: boolean;
  compact?: boolean;
  allowCopyWhenMasked?: boolean;
  allowEyeToggle?: boolean;
  onRequestUnlock?: () => void;
  onRemove?: () => void;
  onEdit?: () => void;
  label?: string;
}) {
  const { notify } = useToast();
  const [result, setResult] = React.useState<GeneratedTotpResult | null>(null);
  const [hiddenLocal, setHiddenLocal] = React.useState(false);
  const [copied, setCopied] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);

  React.useEffect(() => {
    let alive = true;
    const tick = async () => {
      try {
        const next = await generateTotpCode(config);
        if (alive) {
          setResult(next);
          setError(null);
        }
      } catch (err) {
        if (alive) {
          setError(err instanceof Error ? err.message : 'Invalid TOTP secret');
        }
      }
    };
    void tick();
    const id = window.setInterval(() => void tick(), 1000);
    return () => {
      alive = false;
      window.clearInterval(id);
    };
  }, [config]);

  const handleCopy = async () => {
    if (!result) return;
    if (masked && !allowCopyWhenMasked && onRequestUnlock) {
      onRequestUnlock();
      return;
    }
    await copySecretWithAutoClear(result.code, CLIPBOARD_CLEAR_MS, () => {
      notify(`${label} cleared from clipboard`, 'default');
    });
    setCopied(true);
    notify(`${label} copied (auto-clears in 30s)`, 'success');
    window.setTimeout(() => setCopied(false), 1800);
  };

  if (error) {
    return (
      <span className="font-mono text-[11px] text-rose-500" title={error}>
        Invalid 2FA key
      </span>
    );
  }

  const secs = result?.remainingSeconds ?? config.period ?? 30;
  const progress = result?.progress ?? 1;
  const urgent = secs <= 5;
  const warn = secs <= 10 && !urgent;
  const isHidden = masked || hiddenLocal;

  const textColor = urgent
    ? 'text-rose-600 dark:text-rose-400'
    : warn
    ? 'text-amber-600 dark:text-amber-400'
    : 'text-foreground';
  const maskedDots = config.digits === 8 ? '•••• ••••' : '••• •••';
  const loadingDashes = config.digits === 8 ? '---- ----' : '--- ---';

  if (compact) {
    return (
      <div className="inline-flex items-center gap-1.5 rounded border border-border bg-muted/50 px-2 py-0.5">
        <CountdownRing progress={progress} size={14} stroke={2.5} urgent={urgent} warn={warn} />
        {masked ? (
          <button
            type="button"
            onClick={onRequestUnlock}
            className="inline-flex cursor-pointer items-center gap-1 font-mono text-[11px] text-muted-foreground hover:text-foreground"
            title="Verify 2FA to view live authenticator code"
          >
            <Lock className="h-2.5 w-2.5" />
            <span>{maskedDots}</span>
          </button>
        ) : (
          <button
            type="button"
            onClick={() => void handleCopy()}
            className={cn(
              'cursor-pointer font-mono text-xs font-bold tracking-wider hover:underline',
              textColor
            )}
            title="Click to copy 2FA code"
          >
            {result?.formatted ?? loadingDashes}
          </button>
        )}
        <span className="font-mono text-[10px] text-muted-foreground">{secs}s</span>
        <button
          type="button"
          onClick={() => void handleCopy()}
          className="cursor-pointer rounded p-0.5 text-muted-foreground hover:bg-muted hover:text-foreground"
          title={masked && !allowCopyWhenMasked ? 'Verify 2FA to copy code' : 'Copy 2FA code'}
        >
          {copied ? (
            <Check className="h-3 w-3 text-emerald-500" />
          ) : (
            <Copy className="h-3 w-3" />
          )}
        </button>
      </div>
    );
  }

  return (
    <div className="flex items-center gap-2">
      <div className="flex flex-1 items-center justify-between gap-3 rounded-md border border-border bg-background px-3.5 py-2.5">
        <div className="flex min-w-0 items-center gap-3">
          <CountdownRing progress={progress} size={24} stroke={3.5} urgent={urgent} warn={warn} />
          {isHidden ? (
            <span className="font-mono text-lg font-semibold tracking-[0.22em] text-muted-foreground">
              {maskedDots}
            </span>
          ) : (
            <button
              type="button"
              onClick={() => void handleCopy()}
              className={cn(
                'cursor-pointer font-mono text-lg font-semibold tracking-[0.2em] hover:opacity-80',
                textColor
              )}
              title="Click to copy 2FA code"
            >
              {result?.formatted ?? loadingDashes}
            </button>
          )}
        </div>

        <div className="flex items-center gap-1.5">
          {onEdit && (
            <button
              type="button"
              onClick={onEdit}
              className="cursor-pointer rounded px-2 py-1 text-xs text-muted-foreground hover:bg-muted hover:text-foreground"
            >
              Edit
            </button>
          )}
          <button
            type="button"
            onClick={() => void handleCopy()}
            className="cursor-pointer rounded p-1.5 text-muted-foreground hover:bg-muted hover:text-foreground"
            title="Copy 2FA code"
          >
            {copied ? (
              <Check className="h-4 w-4 text-emerald-500" />
            ) : (
              <Copy className="h-4 w-4" />
            )}
          </button>
          {allowEyeToggle && !masked && (
            <button
              type="button"
              onClick={() => setHiddenLocal((v) => !v)}
              className="cursor-pointer rounded p-1.5 text-muted-foreground hover:bg-muted hover:text-foreground"
              aria-label={hiddenLocal ? 'Show 2FA code' : 'Hide 2FA code'}
              title={hiddenLocal ? 'Show 2FA code' : 'Hide 2FA code'}
            >
              {hiddenLocal ? <Eye className="h-4 w-4" /> : <EyeOff className="h-4 w-4" />}
            </button>
          )}
        </div>
      </div>

      {onRemove && (
        <button
          type="button"
          onClick={onRemove}
          className="cursor-pointer rounded-md p-2 text-muted-foreground hover:bg-destructive/10 hover:text-destructive"
          aria-label="Remove Two-Factor Code"
          title="Remove Two-Factor Code"
        >
          <Trash2 className="h-4 w-4" />
        </button>
      )}
    </div>
  );
}
