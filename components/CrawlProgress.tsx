'use client';
import { useState, useEffect, useRef } from 'react';
import type { CrawlFinding } from '@/lib/crawlerChecks';

export interface CrawlProgressProps {
  url: string;
  maxPages: number;
  maxDepth: number;
  onComplete: (findings: CrawlFinding[], pagesScanned: number) => void;
}

interface PageEvent { type: 'page'; page: { url: string; statusCode: number; forms: unknown[]; timingMs: number } }
interface DoneEvent { type: 'done'; pagesScanned: number; skipped: number }
interface ErrorEvent { type: 'error'; url: string; message: string }
interface FindingsEvent { type: 'findings'; findings: CrawlFinding[] }
interface RobotsEvent { type: 'robots'; disallowed: string[] }
type CrawlEvent = PageEvent | DoneEvent | ErrorEvent | FindingsEvent | RobotsEvent | { type: 'start'; totalBudget: number }

const SEVERITY_COLOR: Record<string, string> = {
  critical: 'text-red-400 bg-red-500/10 border-red-500/30',
  high:     'text-orange-400 bg-orange-500/10 border-orange-500/30',
  medium:   'text-amber-400 bg-amber-500/10 border-amber-500/30',
  low:      'text-blue-400 bg-blue-500/10 border-blue-500/30',
  info:     'text-slate-400 bg-slate-500/10 border-slate-500/30',
};

export function CrawlProgress({ url, maxPages, maxDepth, onComplete }: CrawlProgressProps) {
  const [log, setLog]         = useState<string[]>([]);
  const [scanned, setScanned] = useState(0);
  const [issueCount, setIssueCount] = useState(0);
  const [done, setDone]       = useState(false);
  const [cancelled, setCancelled] = useState(false);
  const esRef  = useRef<EventSource | null>(null);
  const findingsRef = useRef<CrawlFinding[]>([]);

  const addLog = (msg: string) =>
    setLog(prev => [msg, ...prev].slice(0, 8));

  useEffect(() => {
    let aborted = false;

    (async () => {
      try {
        const res = await fetch('/api/crawl', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ url, maxPages, maxDepth, authorized: true }),
        });

        if (!res.ok || !res.body) {
          const err = await res.json().catch(() => ({ error: 'Request failed' }));
          addLog(`Error: ${(err as { error?: string }).error ?? 'Request failed'}`);
          setDone(true);
          return;
        }

        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        let buffer = '';

        while (!aborted) {
          const { done: streamDone, value } = await reader.read();
          if (streamDone) break;
          buffer += decoder.decode(value, { stream: true });
          const lines = buffer.split('\n');
          buffer = lines.pop() ?? '';
          for (const line of lines) {
            if (!line.startsWith('data: ')) continue;
            try {
              const event = JSON.parse(line.slice(6)) as CrawlEvent;
              if (event.type === 'page') {
                setScanned(n => n + 1);
                addLog(`[${event.page.statusCode}] ${event.page.url} (${event.page.timingMs}ms)`);
              } else if (event.type === 'error') {
                addLog(`Error: ${event.url} — ${event.message}`);
              } else if (event.type === 'robots') {
                addLog(`Respecting robots.txt (${event.disallowed.length} disallowed paths)`);
              } else if (event.type === 'findings') {
                findingsRef.current = event.findings;
                setIssueCount(event.findings.length);
              } else if (event.type === 'done') {
                setDone(true);
                onComplete(findingsRef.current, event.pagesScanned);
              }
            } catch { /* skip malformed lines */ }
          }
        }
      } catch (err) {
        if (!aborted) addLog(`Connection error: ${(err as Error).message}`);
        setDone(true);
      }
    })();

    return () => { aborted = true; esRef.current?.close(); };
  }, [url, maxPages, maxDepth, onComplete]);

  function handleCancel() {
    esRef.current?.close();
    setCancelled(true);
    setDone(true);
    addLog('Crawl cancelled by user.');
  }

  return (
    <div className="space-y-4">
      {/* Progress bar */}
      <div className="space-y-2">
        <div className="flex items-center justify-between text-sm">
          <span className="text-slate-300">
            {done ? (cancelled ? 'Cancelled' : 'Complete') : 'Crawling…'}
          </span>
          <span className="text-slate-400 tabular-nums">{scanned} / {maxPages} pages</span>
        </div>
        <div className="w-full bg-slate-800 rounded-full h-2">
          <div
            className={`h-2 rounded-full transition-all duration-500 ${done ? (cancelled ? 'bg-slate-500' : 'bg-green-500') : 'bg-indigo-500'}`}
            style={{ width: `${Math.min((scanned / maxPages) * 100, 100)}%` }}
          />
        </div>
      </div>

      {/* Issue tally */}
      {issueCount > 0 && (
        <div className="text-sm text-amber-400">
          {issueCount} potential issue{issueCount > 1 ? 's' : ''} found so far
        </div>
      )}

      {/* Log */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 font-mono text-xs space-y-1 min-h-[8rem] max-h-56 overflow-y-auto flex flex-col-reverse">
        {log.length === 0 && <span className="text-slate-600">Waiting for first page…</span>}
        {log.map((entry, i) => (
          <div key={i} className="text-slate-400 truncate">{entry}</div>
        ))}
      </div>

      {/* Cancel */}
      {!done && (
        <button
          onClick={handleCancel}
          className="text-sm px-4 py-2 rounded-lg border border-red-500/40 text-red-400 hover:bg-red-500/10 transition-colors"
        >
          Cancel Crawl
        </button>
      )}
    </div>
  );
}
