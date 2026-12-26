'use client';

import * as React from 'react';
import { RefreshCw, Check, Copy } from 'lucide-react';
import { evaluatePasswordStrength, generatePassword, type PasswordGenOptions } from '@/lib/crypto';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { useToast } from '@/components/ui/toast';
import { cn } from '@/lib/utils';

export function PasswordStrengthMeter({ password }: { password: string }) {
  const { score, label, entropyBits } = evaluatePasswordStrength(password);
  const bars = [1, 2, 3, 4];

  const activeColor =
    label === 'Strong'
      ? 'bg-emerald-500'
      : label === 'Medium'
      ? 'bg-amber-500'
      : 'bg-rose-500';

  const variant =
    label === 'Strong' ? 'success' : label === 'Medium' ? 'warning' : 'destructive';

  return (
    <div className="space-y-1.5">
      <div className="flex items-center justify-between gap-2 text-xs">
        <div className="flex items-center gap-2">
          <span className="text-muted-foreground">Strength</span>
          {password && <Badge variant={variant}>{label}</Badge>}
        </div>
        {password && (
          <span className="font-mono text-[11px] text-muted-foreground">
            ~{entropyBits} bits entropy
          </span>
        )}
      </div>
      <div className="grid grid-cols-4 gap-1.5">
        {bars.map((idx) => (
          <div
            key={idx}
            className={cn(
              'h-1.5 rounded-full bg-muted transition-colors',
              password && score >= idx && activeColor
            )}
          />
        ))}
      </div>
    </div>
  );
}

export function PasswordGeneratorPanel({
  onApply,
}: {
  onApply: (generated: string) => void;
}) {
  const { notify } = useToast();
  const [options, setOptions] = React.useState<PasswordGenOptions>({
    length: 20,
    uppercase: true,
    lowercase: true,
    numbers: true,
    symbols: true,
  });
  const [preview, setPreview] = React.useState('');
  const [copied, setCopied] = React.useState(false);

  const regenerate = React.useCallback(
    (nextOpts: PasswordGenOptions = options) => {
      setPreview(generatePassword(nextOpts));
    },
    [options]
  );

  React.useEffect(() => {
    setPreview(generatePassword(options));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const updateOption = <K extends keyof PasswordGenOptions>(
    key: K,
    value: PasswordGenOptions[K]
  ) => {
    const next = { ...options, [key]: value };
    // Ensure at least one pool stays active
    if (!next.uppercase && !next.lowercase && !next.numbers && !next.symbols) {
      return;
    }
    setOptions(next);
    regenerate(next);
  };

  const handleCopy = async () => {
    if (!preview) return;
    await navigator.clipboard.writeText(preview);
    setCopied(true);
    notify('Generated password copied to clipboard', 'success');
    window.setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="space-y-4">
      <div className="flex items-center gap-2 rounded-md border border-border bg-muted/40 p-2.5">
        <code className="flex-1 break-all font-mono text-sm text-foreground">{preview}</code>
        <Button variant="ghost" size="icon" onClick={handleCopy} title="Copy generated password">
          {copied ? <Check className="h-4 w-4 text-emerald-500" /> : <Copy className="h-4 w-4" />}
        </Button>
        <Button variant="ghost" size="icon" onClick={() => regenerate()} title="Regenerate">
          <RefreshCw className="h-4 w-4" />
        </Button>
      </div>

      <PasswordStrengthMeter password={preview} />

      <div className="space-y-2">
        <div className="flex items-center justify-between text-xs">
          <span className="font-medium text-foreground">Length</span>
          <span className="font-mono text-muted-foreground">{options.length} chars</span>
        </div>
        <input
          type="range"
          min={8}
          max={64}
          value={options.length}
          onChange={(e) => updateOption('length', Number(e.target.value))}
          className="w-full accent-primary"
        />
      </div>

      <div className="grid grid-cols-2 gap-2 text-xs">
        {(
          [
            ['uppercase', 'Uppercase (A–Z)'],
            ['lowercase', 'Lowercase (a–z)'],
            ['numbers', 'Numbers (2–9)'],
            ['symbols', 'Symbols (!@#$)'],
          ] as const
        ).map(([key, label]) => (
          <label
            key={key}
            className="flex cursor-pointer items-center gap-2 rounded-md border border-border bg-background px-2.5 py-2 hover:bg-muted/40"
          >
            <input
              type="checkbox"
              checked={options[key]}
              onChange={(e) => updateOption(key, e.target.checked)}
              className="h-3.5 w-3.5 accent-primary"
            />
            <span>{label}</span>
          </label>
        ))}
      </div>

      <Button
        variant="secondary"
        className="w-full"
        onClick={() => {
          onApply(preview);
          notify('Applied generated password', 'success');
        }}
      >
        Use This Password
      </Button>
    </div>
  );
}
