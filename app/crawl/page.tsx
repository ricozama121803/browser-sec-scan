'use client';
import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { CrawlProgress } from '@/components/CrawlProgress';
import type { CrawlFinding } from '@/lib/crawlerChecks';

type Phase = 'form' | 'scanning' | 'done';

export default function CrawlPage() {
  const [url, setUrl]           = useState('');
  const [maxPages, setMaxPages] = useState(20);
  const [maxDepth, setMaxDepth] = useState(3);
  const [authorized, setAuthorized] = useState(false);
  const [error, setError]       = useState('');
  const [phase, setPhase]       = useState<Phase>('form');
  const router = useRouter();

  function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError('');

    try { new URL(url.startsWith('http') ? url : `https://${url}`); }
    catch { setError('Please enter a valid URL.'); return; }

    if (!authorized) { setError('You must confirm authorization before scanning.'); return; }
    setPhase('scanning');
  }

  function handleComplete(findings: CrawlFinding[], pagesScanned: number) {
    sessionStorage.setItem('bss-crawl-result', JSON.stringify({ url, findings, pagesScanned, scannedAt: new Date().toISOString() }));
    router.push('/crawl-results');
  }

  return (
    <main className="min-h-screen flex flex-col">
      {/* Nav */}
      <div className="border-b border-slate-800 bg-slate-950/80 backdrop-blur-sm sticky top-0 z-10">
        <div className="max-w-3xl mx-auto px-4 py-3 flex items-center gap-3">
          <button
            onClick={() => router.push('/')}
            className="flex items-center gap-1.5 text-sm text-slate-400 hover:text-slate-200 transition-colors"
          >
            <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
              <path strokeLinecap="round" strokeLinejoin="round" d="M10.5 19.5L3 12m0 0l7.5-7.5M3 12h18" />
            </svg>
            Home
          </button>
          <span className="text-sm text-slate-500 font-medium">Deep Scan</span>
        </div>
      </div>

      <div className="flex-1 flex items-start justify-center px-4 pt-12 pb-8">
        <div className="w-full max-w-2xl space-y-6">
          {/* Header */}
          <div className="text-center space-y-2">
            <h1 className="text-2xl font-bold text-slate-100">Deep Scan</h1>
            <p className="text-slate-400 text-sm max-w-lg mx-auto">
              Crawls your web app like a real browser — discovering routes, forms, cookies, and headers across all pages, not just the homepage.
            </p>
          </div>

          {/* Authorization warning */}
          <div className="bg-amber-500/5 border border-amber-500/20 rounded-xl p-4 space-y-2">
            <div className="flex items-center gap-2">
              <svg className="w-5 h-5 text-amber-400 shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
                <path strokeLinecap="round" strokeLinejoin="round" d="M12 9v3.75m-9.303 3.376c-.866 1.5.217 3.374 1.948 3.374h14.71c1.73 0 2.813-1.874 1.948-3.374L13.949 3.378c-.866-1.5-3.032-1.5-3.898 0L2.697 16.126zM12 15.75h.007v.008H12v-.008z" />
              </svg>
              <span className="text-amber-300 font-medium text-sm">Authorized Use Only</span>
            </div>
            <p className="text-amber-200/70 text-sm leading-relaxed">
              This tool crawls web applications and probes for security weaknesses. Only use it on sites you own or have written permission to test. Unauthorized scanning may violate computer fraud laws. This scanner is designed for defensive testing — it never submits forms, injects payloads, or exploits vulnerabilities.
            </p>
          </div>

          {/* Form */}
          {phase === 'form' && (
            <form onSubmit={handleSubmit} className="bg-slate-900 border border-slate-800 rounded-2xl p-6 space-y-5">
              {/* URL */}
              <div className="space-y-2">
                <label className="block text-sm font-medium text-slate-300">Target URL</label>
                <input
                  type="text"
                  value={url}
                  onChange={e => setUrl(e.target.value)}
                  placeholder="https://myapp.com"
                  className="w-full bg-slate-800 border border-slate-700 rounded-xl px-4 py-3 text-slate-100 text-sm placeholder:text-slate-500 focus:outline-none focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500 transition-colors"
                  required
                />
              </div>

              {/* Options */}
              <div className="grid grid-cols-2 gap-4">
                <div className="space-y-2">
                  <label className="block text-sm font-medium text-slate-300">
                    Max Pages
                    <span className="ml-1 text-xs text-slate-500">(1–50)</span>
                  </label>
                  <input
                    type="number"
                    min={1} max={50}
                    value={maxPages}
                    onChange={e => setMaxPages(Math.min(50, Math.max(1, Number(e.target.value))))}
                    className="w-full bg-slate-800 border border-slate-700 rounded-xl px-4 py-2.5 text-slate-100 text-sm focus:outline-none focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500 transition-colors"
                  />
                </div>
                <div className="space-y-2">
                  <label className="block text-sm font-medium text-slate-300">
                    Max Depth
                    <span className="ml-1 text-xs text-slate-500">(1–5)</span>
                  </label>
                  <input
                    type="number"
                    min={1} max={5}
                    value={maxDepth}
                    onChange={e => setMaxDepth(Math.min(5, Math.max(1, Number(e.target.value))))}
                    className="w-full bg-slate-800 border border-slate-700 rounded-xl px-4 py-2.5 text-slate-100 text-sm focus:outline-none focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500 transition-colors"
                  />
                </div>
              </div>

              {/* Auth checkbox */}
              <label className="flex items-start gap-3 cursor-pointer group">
                <div className="relative mt-0.5 shrink-0">
                  <input
                    type="checkbox"
                    checked={authorized}
                    onChange={e => setAuthorized(e.target.checked)}
                    className="sr-only"
                  />
                  <div className={`w-5 h-5 rounded border-2 flex items-center justify-center transition-colors ${authorized ? 'bg-indigo-600 border-indigo-600' : 'border-slate-600 group-hover:border-slate-400'}`}>
                    {authorized && (
                      <svg className="w-3 h-3 text-white" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={3}>
                        <path strokeLinecap="round" strokeLinejoin="round" d="M5 13l4 4L19 7" />
                      </svg>
                    )}
                  </div>
                </div>
                <span className="text-sm text-slate-300 leading-relaxed">
                  I own this site or have written permission to test it. I understand this scan will make real HTTP requests to the target.
                </span>
              </label>

              {error && (
                <p className="text-sm text-red-400 flex items-center gap-1.5">
                  <svg className="w-4 h-4 shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}><path strokeLinecap="round" strokeLinejoin="round" d="M12 9v3.75m0 3.75h.007v-.008H12V17.25z M12 3.75a8.25 8.25 0 100 16.5 8.25 8.25 0 000-16.5z"/></svg>
                  {error}
                </p>
              )}

              <button
                type="submit"
                disabled={!authorized}
                className="w-full py-3 rounded-xl font-semibold text-sm transition-all bg-indigo-600 hover:bg-indigo-500 text-white disabled:opacity-40 disabled:cursor-not-allowed"
              >
                Start Deep Scan
              </button>
            </form>
          )}

          {/* Progress */}
          {phase === 'scanning' && (
            <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6">
              <h2 className="text-sm font-medium text-slate-300 mb-4">Scanning {url}</h2>
              <CrawlProgress
                url={url.startsWith('http') ? url : `https://${url}`}
                maxPages={maxPages}
                maxDepth={maxDepth}
                onComplete={handleComplete}
              />
            </div>
          )}
        </div>
      </div>
    </main>
  );
}
