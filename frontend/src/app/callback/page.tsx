'use client';

import * as React from 'react';
import { useRouter } from 'next/navigation';
import { ShieldCheck, AlertTriangle } from 'lucide-react';
import { useAuth } from '@/lib/auth';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';

export default function OidcCallbackPage() {
  const router = useRouter();
  const { handleOidcCallback } = useAuth();
  const [error, setError] = React.useState<string | null>(null);
  const ranRef = React.useRef(false);

  React.useEffect(() => {
    if (ranRef.current) return;
    ranRef.current = true;

    (async () => {
      try {
        await handleOidcCallback();
        router.replace('/unlock');
      } catch (err) {
        setError(err instanceof Error ? err.message : 'OIDC authentication failed.');
      }
    })();
  }, [handleOidcCallback, router]);

  return (
    <div className="flex min-h-screen items-center justify-center bg-background p-6">
      <Card className="w-full max-w-md">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            {error ? (
              <>
                <AlertTriangle className="h-5 w-5 text-destructive" />
                <span>Sign-in Failed</span>
              </>
            ) : (
              <>
                <ShieldCheck className="h-5 w-5 animate-pulse text-primary" />
                <span>Completing AngkorGate SSO...</span>
              </>
            )}
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-4 text-sm text-muted-foreground">
          {error ? (
            <>
              <p>{error}</p>
              <Button onClick={() => router.replace('/')} className="w-full">
                Return to Sign In
              </Button>
            </>
          ) : (
            <p>Exchanging authorization code with PKCE verifier. Please wait.</p>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
