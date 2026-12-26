'use client';

import * as React from 'react';
import jsQR from 'jsqr';
import { QrCode, Keyboard, Camera, Upload, ShieldCheck, X } from 'lucide-react';
import { Dialog } from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Input, Label } from '@/components/ui/input';
import { TotpCodeWidget } from '@/components/security/TotpCodeWidget';
import { parseTotpInput } from '@/lib/totpClient';
import type { VaultTotpConfig } from '@/lib/types';

type Mode = 'choose' | 'scan' | 'manual';

async function decodeQrFromImageFile(file: File): Promise<string> {
  const dataUrl = await new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result ?? ''));
    reader.onerror = () => reject(new Error('Failed to read image file.'));
    reader.readAsDataURL(file);
  });

  const img = await new Promise<HTMLImageElement>((resolve, reject) => {
    const el = new Image();
    el.onload = () => resolve(el);
    el.onerror = () => reject(new Error('Unable to load image.'));
    el.src = dataUrl;
  });

  const canvas = document.createElement('canvas');
  canvas.width = img.naturalWidth || img.width;
  canvas.height = img.naturalHeight || img.height;
  const ctx = canvas.getContext('2d');
  if (!ctx) throw new Error('Canvas unavailable in this browser.');
  ctx.drawImage(img, 0, 0, canvas.width, canvas.height);

  const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
  const decoded = jsQR(imageData.data, imageData.width, imageData.height, {
    inversionAttempts: 'attemptBoth',
  });
  if (!decoded?.data) {
    throw new Error('No QR code detected in this image. Try a sharper screenshot of the QR code.');
  }
  return decoded.data;
}

export function AddTwoFactorDialog({
  open,
  onOpenChange,
  initialConfig = null,
  defaultIssuer = '',
  defaultAccount = '',
  onAdd,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  initialConfig?: VaultTotpConfig | null;
  defaultIssuer?: string;
  defaultAccount?: string;
  onAdd: (config: VaultTotpConfig) => void;
}) {
  const [mode, setMode] = React.useState<Mode>('choose');
  const [issuer, setIssuer] = React.useState('');
  const [account, setAccount] = React.useState('');
  const [secretInput, setSecretInput] = React.useState('');
  const [algorithm, setAlgorithm] = React.useState<'SHA-1' | 'SHA-256' | 'SHA-512'>('SHA-1');
  const [digits, setDigits] = React.useState<6 | 8>(6);
  const [period, setPeriod] = React.useState<number>(30);
  const [error, setError] = React.useState<string | null>(null);
  const [scanning, setScanning] = React.useState(false);

  const fileInputRef = React.useRef<HTMLInputElement>(null);
  const videoRef = React.useRef<HTMLVideoElement>(null);
  const streamRef = React.useRef<MediaStream | null>(null);
  const rafRef = React.useRef<number | null>(null);

  const stopCamera = React.useCallback(() => {
    if (rafRef.current !== null) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((t) => t.stop());
      streamRef.current = null;
    }
    setScanning(false);
  }, []);

  // Reset form when dialog opens/closes
  React.useEffect(() => {
    if (!open) {
      stopCamera();
      return;
    }
    setError(null);
    if (initialConfig) {
      setMode('manual');
      setIssuer(initialConfig.issuer ?? defaultIssuer);
      setAccount(initialConfig.label ?? defaultAccount);
      setSecretInput(initialConfig.secret);
      setAlgorithm(initialConfig.algorithm ?? 'SHA-1');
      setDigits(initialConfig.digits ?? 6);
      setPeriod(initialConfig.period ?? 30);
    } else {
      setMode('choose');
      setIssuer(defaultIssuer);
      setAccount(defaultAccount);
      setSecretInput('');
      setAlgorithm('SHA-1');
      setDigits(6);
      setPeriod(30);
    }
  }, [open, initialConfig, defaultIssuer, defaultAccount, stopCamera]);

  const applyParsedUri = React.useCallback(
    (rawData: string) => {
      const parsed = parseTotpInput(rawData);
      setSecretInput(parsed.secret);
      setIssuer(parsed.issuer ?? defaultIssuer);
      setAccount(parsed.label ?? defaultAccount);
      setAlgorithm(parsed.algorithm ?? 'SHA-1');
      setDigits(parsed.digits ?? 6);
      setPeriod(parsed.period ?? 30);
      setError(null);
      stopCamera();
      setMode('manual');
    },
    [defaultIssuer, defaultAccount, stopCamera]
  );

  // Live camera QR scanning
  React.useEffect(() => {
    if (!open || mode !== 'scan') {
      stopCamera();
      return;
    }
    let cancelled = false;

    (async () => {
      try {
        if (!navigator.mediaDevices?.getUserMedia) {
          throw new Error('Camera access is unavailable in this browser. Use Upload or Manual Entry.');
        }
        const stream = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: 'environment' },
        });
        if (cancelled) {
          stream.getTracks().forEach((t) => t.stop());
          return;
        }
        streamRef.current = stream;
        if (videoRef.current) {
          videoRef.current.srcObject = stream;
          await videoRef.current.play();
        }
        setScanning(true);

        const canvas = document.createElement('canvas');
        const ctx = canvas.getContext('2d');
        const scanLoop = () => {
          if (cancelled || !videoRef.current || !ctx) return;
          const video = videoRef.current;
          if (video.readyState === video.HAVE_ENOUGH_DATA && video.videoWidth > 0) {
            canvas.width = video.videoWidth;
            canvas.height = video.videoHeight;
            ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
            const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
            const decoded = jsQR(imgData.data, imgData.width, imgData.height);
            if (decoded?.data) {
              try {
                applyParsedUri(decoded.data);
                return;
              } catch (err) {
                setError(err instanceof Error ? err.message : 'Invalid QR code payload.');
              }
            }
          }
          rafRef.current = requestAnimationFrame(scanLoop);
        };
        rafRef.current = requestAnimationFrame(scanLoop);
      } catch (err) {
        setError(
          err instanceof Error
            ? err.message
            : 'Unable to access camera. Check permissions or use Upload.'
        );
        setScanning(false);
      }
    })();

    return () => {
      cancelled = true;
      stopCamera();
    };
  }, [open, mode, applyParsedUri, stopCamera]);

  const handleUploadQr = async (e: React.ChangeEvent<HTMLInputElement>) => {
    setError(null);
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    try {
      const qrText = await decodeQrFromImageFile(file);
      applyParsedUri(qrText);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to decode QR image.');
    }
  };

  const handleSecretChange = (raw: string) => {
    setSecretInput(raw);
    setError(null);
    if (raw.trim().toLowerCase().startsWith('otpauth://')) {
      try {
        applyParsedUri(raw);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Invalid otpauth:// URI.');
      }
    }
  };

  const builtConfig = React.useMemo<VaultTotpConfig | null>(() => {
    if (!secretInput.trim()) return null;
    try {
      const parsed = parseTotpInput(secretInput);
      return {
        secret: parsed.secret,
        issuer: issuer.trim() || parsed.issuer || undefined,
        label: account.trim() || parsed.label || undefined,
        algorithm,
        digits,
        period: Math.min(120, Math.max(10, Number(period) || 30)),
      };
    } catch {
      return null;
    }
  }, [secretInput, issuer, account, algorithm, digits, period]);

  const handleAdd = () => {
    if (!builtConfig) {
      setError('Enter a valid Base32 secret key or upload/scan a QR code.');
      return;
    }
    onAdd(builtConfig);
    onOpenChange(false);
  };

  const handleManualKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (e.key === 'Enter' && (e.target as HTMLElement).tagName !== 'BUTTON') {
      e.preventDefault();
      e.stopPropagation();
      handleAdd();
    }
  };

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next) stopCamera();
        onOpenChange(next);
      }}
      title="Add Two-Factor Code"
      description="Decoded and encrypted 100% locally in your browser — never sent to any server."
    >
      <input
        ref={fileInputRef}
        type="file"
        accept="image/*"
        onChange={handleUploadQr}
        className="sr-only"
      />

      {mode === 'choose' && (
        <div className="space-y-4">
          <div className="divide-y divide-border rounded-md border border-border">
            <div className="flex items-center justify-between gap-3 px-4 py-3.5">
              <div className="flex items-center gap-3">
                <QrCode className="h-5 w-5 text-primary" />
                <span className="text-sm font-medium text-foreground">QR Code</span>
              </div>
              <div className="flex items-center gap-3">
                <button
                  type="button"
                  onClick={() => {
                    setError(null);
                    setMode('scan');
                  }}
                  className="cursor-pointer text-sm font-medium text-cyan-600 hover:underline dark:text-cyan-400"
                >
                  Scan
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setError(null);
                    fileInputRef.current?.click();
                  }}
                  className="cursor-pointer text-sm font-medium text-cyan-600 hover:underline dark:text-cyan-400"
                >
                  Upload
                </button>
              </div>
            </div>

            <div className="flex items-center justify-between gap-3 px-4 py-3.5">
              <div className="flex items-center gap-3">
                <Keyboard className="h-5 w-5 text-primary" />
                <span className="text-sm font-medium text-foreground">Manual Entry</span>
              </div>
              <button
                type="button"
                onClick={() => {
                  setError(null);
                  setMode('manual');
                }}
                className="cursor-pointer text-sm font-medium text-cyan-600 hover:underline dark:text-cyan-400"
              >
                Setup
              </button>
            </div>
          </div>

          {error && (
            <div className="rounded-md border border-rose-500/35 bg-rose-500/10 px-3 py-2 text-xs text-rose-700 dark:text-rose-300">
              {error}
            </div>
          )}

          <div className="flex justify-end gap-2 pt-1">
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              Cancel
            </Button>
            <Button type="button" disabled>
              Add
            </Button>
          </div>
        </div>
      )}

      {mode === 'scan' && (
        <div className="space-y-4">
          <div className="relative overflow-hidden rounded-lg border border-border bg-slate-950">
            <video ref={videoRef} className="h-64 w-full object-cover" muted playsInline />
            {scanning && (
              <div className="pointer-events-none absolute inset-0 flex items-center justify-center">
                <div className="h-40 w-40 rounded-lg border-2 border-emerald-400/80 shadow-[0_0_0_9999px_rgba(0,0,0,0.45)]" />
              </div>
            )}
            <button
              type="button"
              onClick={() => {
                stopCamera();
                setMode('choose');
              }}
              aria-label="Stop scanning"
              className="absolute top-2 right-2 rounded-md bg-slate-900/80 p-1.5 text-white hover:bg-slate-800"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          <div className="flex items-center justify-between text-xs text-muted-foreground">
            <span className="inline-flex items-center gap-1.5">
              <Camera className="h-3.5 w-3.5 text-primary" />
              Point your camera at Google, GitHub, or AWS QR code
            </span>
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex cursor-pointer items-center gap-1 text-cyan-600 hover:underline dark:text-cyan-400"
            >
              <Upload className="h-3.5 w-3.5" />
              Upload image
            </button>
          </div>

          {error && (
            <div className="rounded-md border border-rose-500/35 bg-rose-500/10 px-3 py-2 text-xs text-rose-700 dark:text-rose-300">
              {error}
            </div>
          )}

          <div className="flex justify-between gap-2">
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => {
                stopCamera();
                setMode('manual');
              }}
            >
              Enter Manually
            </Button>
            <Button
              type="button"
              variant="outline"
              onClick={() => {
                stopCamera();
                setMode('choose');
              }}
            >
              Back
            </Button>
          </div>
        </div>
      )}

      {mode === 'manual' && (
        <div onKeyDown={handleManualKeyDown} className="space-y-3.5">
          <div className="space-y-1">
            <Label htmlFor="totp-issuer">Issuer</Label>
            <Input
              id="totp-issuer"
              placeholder="Google, GitHub, Acme Corp"
              value={issuer}
              onChange={(e) => setIssuer(e.target.value)}
            />
          </div>

          <div className="space-y-1">
            <Label htmlFor="totp-account">Account</Label>
            <Input
              id="totp-account"
              placeholder="user@example.com"
              value={account}
              onChange={(e) => setAccount(e.target.value)}
            />
          </div>

          <div className="space-y-1">
            <Label htmlFor="totp-secret-key">Secret Key</Label>
            <Input
              id="totp-secret-key"
              placeholder="1234 5678 abcd efgh"
              value={secretInput}
              onChange={(e) => handleSecretChange(e.target.value)}
              className="font-mono"
              autoComplete="off"
              autoFocus
              required
            />
          </div>

          <div className="space-y-1">
            <Label htmlFor="totp-algorithm">Algorithm</Label>
            <select
              id="totp-algorithm"
              value={algorithm}
              onChange={(e) =>
                setAlgorithm(e.target.value as 'SHA-1' | 'SHA-256' | 'SHA-512')
              }
              className="flex h-9 w-full rounded-md border border-input bg-background px-3 text-sm text-foreground focus-visible:border-primary focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-primary"
            >
              <option value="SHA-1">HMAC-SHA-1</option>
              <option value="SHA-256">HMAC-SHA-256</option>
              <option value="SHA-512">HMAC-SHA-512</option>
            </select>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1">
              <Label htmlFor="totp-digits-input">Digits</Label>
              <Input
                id="totp-digits-input"
                type="number"
                min={6}
                max={8}
                step={2}
                value={digits}
                onChange={(e) => setDigits(Number(e.target.value) === 8 ? 8 : 6)}
                className="font-mono"
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="totp-period-input">Token Period (Seconds)</Label>
              <Input
                id="totp-period-input"
                type="number"
                min={10}
                max={120}
                value={period}
                onChange={(e) => setPeriod(Number(e.target.value))}
                className="font-mono"
              />
            </div>
          </div>

          {builtConfig && (
            <div className="pt-1">
              <TotpCodeWidget config={builtConfig} label="Preview 2FA Code" />
            </div>
          )}

          {error && (
            <div className="rounded-md border border-rose-500/35 bg-rose-500/10 px-3 py-2 text-xs text-rose-700 dark:text-rose-300">
              {error}
            </div>
          )}

          <div className="flex items-center justify-between pt-1">
            <button
              type="button"
              onClick={() => {
                setError(null);
                setMode('choose');
              }}
              className="cursor-pointer text-xs font-medium text-cyan-600 hover:underline dark:text-cyan-400"
            >
              Use QR Code
            </button>
            <div className="flex items-center gap-2">
              <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
                Cancel
              </Button>
              <Button type="button" onClick={handleAdd} disabled={!builtConfig}>
                <ShieldCheck className="h-4 w-4" />
                <span>Add</span>
              </Button>
            </div>
          </div>
        </div>
      )}
    </Dialog>
  );
}
