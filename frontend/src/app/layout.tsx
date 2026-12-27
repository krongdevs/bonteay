import type { Metadata } from 'next';
import { Inter, JetBrains_Mono } from 'next/font/google';
import './globals.css';
import { ThemeProvider } from '@/components/layout/ThemeProvider';
import { ToastProvider } from '@/components/ui/toast';
import { AuthProvider } from '@/lib/auth';
import { VaultProvider } from '@/lib/vault';

const inter = Inter({
  subsets: ['latin'],
  variable: '--font-inter',
  display: 'swap',
});

const jetbrainsMono = JetBrains_Mono({
  subsets: ['latin'],
  variable: '--font-jetbrains-mono',
  display: 'swap',
});

export const metadata: Metadata = {
  title: 'Bonteay — Zero-Knowledge Password Manager',
  description:
    'Client-side AES-256-GCM zero-knowledge password vault secured with AngkorGate OIDC SSO.',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning className={`${inter.variable} ${jetbrainsMono.variable}`}>
      <head>
        {/* eslint-disable-next-line @next/next/no-sync-scripts */}
        <script src="/runtime-config.js" />
      </head>
      <body className="min-h-screen bg-background font-sans text-foreground antialiased">
        <div className="cyber-grid-bg" aria-hidden="true" />
        <div className="relative z-10 min-h-screen">
          <ThemeProvider>
            <ToastProvider>
              <AuthProvider>
                <VaultProvider>{children}</VaultProvider>
              </AuthProvider>
            </ToastProvider>
          </ThemeProvider>
        </div>
      </body>
    </html>
  );
}
