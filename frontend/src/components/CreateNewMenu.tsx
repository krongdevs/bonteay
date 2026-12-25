'use client';

import * as React from 'react';
import {
  Plus,
  ChevronDown,
  FileText,
  Folder,
  FolderGit2,
  Dices,
  Upload,
} from 'lucide-react';
import { Button } from '@/components/ui/button';

export function CreateNewMenu({
  onNewRecord,
  onNewFolder,
  onNewSharedFolder,
  onGeneratePassword,
  onImportPasswords,
}: {
  onNewRecord: () => void;
  onNewFolder: () => void;
  onNewSharedFolder: () => void;
  onGeneratePassword: () => void;
  onImportPasswords: () => void;
}) {
  const [open, setOpen] = React.useState(false);
  const rootRef = React.useRef<HTMLDivElement>(null);

  React.useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    document.addEventListener('mousedown', onDown);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDown);
      document.removeEventListener('keydown', onKey);
    };
  }, [open]);

  const run = (fn: () => void) => {
    setOpen(false);
    fn();
  };

  return (
    <div ref={rootRef} className="relative">
      <Button onClick={() => setOpen((v) => !v)} aria-expanded={open} aria-haspopup="menu">
        <Plus className="h-4 w-4" />
        <span>Create New</span>
        <ChevronDown className={`h-3.5 w-3.5 transition-transform ${open ? 'rotate-180' : ''}`} />
      </Button>

      {open && (
        <div
          role="menu"
          className="absolute right-0 z-40 mt-2 w-56 rounded-lg border border-border bg-card p-1.5 shadow-xl"
        >
          <div className="px-2.5 py-1.5 text-[11px] font-medium text-muted-foreground">
            Create New
          </div>
          <button
            type="button"
            role="menuitem"
            onClick={() => run(onNewRecord)}
            className="flex w-full cursor-pointer items-center gap-2.5 rounded-md px-2.5 py-2 text-sm text-foreground transition-colors hover:bg-muted"
          >
            <FileText className="h-4 w-4 text-primary" />
            <span>Record</span>
          </button>
          <button
            type="button"
            role="menuitem"
            onClick={() => run(onNewFolder)}
            className="flex w-full cursor-pointer items-center gap-2.5 rounded-md px-2.5 py-2 text-sm text-foreground transition-colors hover:bg-muted"
          >
            <Folder className="h-4 w-4 text-amber-500" />
            <span>Folder</span>
          </button>
          <button
            type="button"
            role="menuitem"
            onClick={() => run(onNewSharedFolder)}
            className="flex w-full cursor-pointer items-center gap-2.5 rounded-md px-2.5 py-2 text-sm text-foreground transition-colors hover:bg-muted"
          >
            <FolderGit2 className="h-4 w-4 text-emerald-500" />
            <span>Shared Folder</span>
          </button>
          <button
            type="button"
            role="menuitem"
            onClick={() => run(onGeneratePassword)}
            className="flex w-full cursor-pointer items-center gap-2.5 rounded-md px-2.5 py-2 text-sm text-foreground transition-colors hover:bg-muted"
          >
            <Dices className="h-4 w-4 text-sky-500" />
            <span>Generate Password</span>
          </button>
          <div className="my-1 border-t border-border" />
          <button
            type="button"
            role="menuitem"
            onClick={() => run(onImportPasswords)}
            className="flex w-full cursor-pointer items-center gap-2.5 rounded-md px-2.5 py-2 text-sm text-primary transition-colors hover:bg-muted"
          >
            <Upload className="h-4 w-4" />
            <span>Import My Passwords</span>
          </button>
        </div>
      )}
    </div>
  );
}
