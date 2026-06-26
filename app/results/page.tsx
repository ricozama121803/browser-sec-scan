'use client';
import { useEffect, useState, Suspense } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import { ScoreGauge } from '@/components/ScoreGauge';
import { CategorySection } from '@/components/CategorySection';
import { generateLLMReport } from '@/lib/generateLLMReport';
import { encodeReport, decodeReport } from '@/lib/shareReport';
import type { ScanReport, ScanResult, ScanCategory } from '@/types/scan';

type GroupedResults = Record<ScanCategory, ScanResult[]>;

function groupResults(results: ScanResult[]): GroupedResults {
  return results.reduce((acc, r) => {
    if (!acc[r.category]) acc[r.category] = [];
    acc[r.category].push(r);
    return acc;
  }, {} as GroupedResults);
}

const CATEGORIES: { key: ScanCategory; title: string; icon: string }[] = [
  { key: 'transport',  title: 'Transport Security',       icon: '🔒' },
  { key: 'headers',    title: 'Security Headers',         icon: '🛡️'  },
  { key: 'cookies',    title: 'Cookie Security',          icon: '🍪' },
  { key: 'cors',       title: 'CORS Configuration',       icon: '🌐' },
  { key: 'source',     title: 'Source Code Analysis',     icon: '🔍' },
  { key: 'dns',        title: 'DNS Security',             icon: '🌍' },
  { key: 'disclosure', title: 'Information Disclosure',   icon: '👁️' },
];

const scoreColor = (s: number) =>
  s >= 90 ? 'text-green-400' : s >= 75 ? 'text-lime-400' : s >= 50 ? 'text-amber-400' : 'text-red-400';

function downloadLLMReport(report: ScanReport) {
  const md = generateLLMReport(report);
  let hostname = report.url;
  try { hostname = new URL(report.url).hostname; } catch { /* keep raw */ }
  const filename = `security-scan-${hostname}-${new Date(report.scannedAt).toISOString().slice(0, 10)}.md`;
  const blob = new Blob([md], { type: 'text/markdown;charset=utf-8' });
  const url  = URL.createObjectURL(blob);
  const a    = document.createElement('a');
  a.href = url; a.download = filename; a.click();
  URL.revokeObjectURL(url);
}

function LoadingSpinner() {
  return (
    <div className="min-h-screen flex items-center justify-center">
      <div className="animate-spin w-8 h-8 border-2 border-indigo-500 border-t-transparent rounded-full" />
    </div>
  );
}

// Inner component — uses useSearchParams (requires Suspense boundary)
function ResultsContent() {
  const [report, setReport]     = useState<ScanReport | null>(null);
  const [copied, setCopied]     = useState(false);
  const [shareState, setShareState] = useState<'idle' | 'copying' | 'copied' | 'error'>('idle');
  const router       = useRouter();
  const searchParams = useSearchParams();

  useEffect(() => {
    const encoded = searchParams.get('r');

    if (encoded) {
      decodeReport(encoded)
        .then(setReport)
        .catch(() => router.replace('/'));
      return;
    }

    const raw = sessionStorage.getItem('bss-scan-result');
    if (!raw) { router.replace('/'); return; }
    try { setReport(JSON.parse(raw) as ScanReport); }
    catch { router.replace('/'); }
  }, [router, searchParams]);

  if (!report) return <LoadingSpinner />;

  const grouped = groupResults(report.results);
  const passes  = report.results.filter(r => r.status === 'pass').length;
  const warns   = report.results.filter(r => r.status === 'warn').length;
  const fails   = report.results.filter(r => r.status === 'fail').length;

  let hostname = report.url;
  try { hostname = new URL(report.url).hostname; } catch { /* keep raw */ }

  async function handleShare() {
    if (shareState !== 'idle') return;
    if (typeof CompressionStream === 'undefined') { setShareState('error'); setTimeout(() => setShareState('idle'), 3000); return; }
    setShareState('copying');
    try {
      const enc = await encodeReport(report!);
      const url = `${window.location.origin}/results?r=${enc}`;
      await navigator.clipboard.writeText(url);
      setShareState('copied');
      setTimeout(() => setShareState('idle'), 2000);
    } catch {
      setShareState('error');
      setTimeout(() => setShareState('idle'), 3000);
    }
  }

  return (
    <main className="min-h-screen">
      {/* Nav */}
      <div className="border-b border-slate-800 bg-slate-950/80 backdrop-blur-sm sticky top-0 z-10">
        <div className="max-w-5xl mx-auto px-4 py-3 flex items-center gap-3">
          <div className="flex items-center gap-3 shrink-0">
            <button
              onClick={() => router.push('/')}
              className="flex items-center gap-1.5 text-sm text-slate-400 hover:text-slate-200 transition-colors"
            >
              <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
                <path strokeLinecap="round" strokeLinejoin="round" d="M10.5 19.5L3 12m0 0l7.5-7.5M3 12h18" />
              </svg>
              New Scan
            </button>
            <button
              onClick={() => router.push('/crawl')}
              className="text-sm text-indigo-400 hover:text-indigo-300 transition-colors"
            >
              Deep Scan →
            </button>
          </div>

          <span className="text-xs text-slate-500 font-mono truncate flex-1 text-center">{hostname}</span>

          <div className="flex items-center gap-2 shrink-0">
            {/* Share */}
            <button
              title="Copy shareable link"
              onClick={handleShare}
              className="flex items-center gap-1.5 text-xs px-2.5 py-1.5 rounded-lg border border-slate-700 text-slate-400 hover:text-slate-200 hover:border-slate-500 transition-colors"
            >
              {shareState === 'copied' ? (
                <><svg className="w-3.5 h-3.5 text-green-400" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2.5}><path strokeLinecap="round" strokeLinejoin="round" d="M5 13l4 4L19 7" /></svg><span className="text-green-400">Link copied</span></>
              ) : shareState === 'copying' ? (
                <><svg className="w-3.5 h-3.5 animate-spin" fill="none" viewBox="0 0 24 24"><circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"/><path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z"/></svg>Sharing…</>
              ) : shareState === 'error' ? (
                <><svg className="w-3.5 h-3.5 text-red-400" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}><path strokeLinecap="round" strokeLinejoin="round" d="M6 18L18 6M6 6l12 12" /></svg><span className="text-red-400">Failed</span></>
              ) : (
                <><svg className="w-3.5 h-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}><path strokeLinecap="round" strokeLinejoin="round" d="M13.828 10.172a4 4 0 00-5.656 0l-4 4a4 4 0 105.656 5.656l1.102-1.101m-.758-4.899a4 4 0 005.656 0l4-4a4 4 0 00-5.656-5.656l-1.1 1.1" /></svg>Share</>
              )}
            </button>

            {/* Copy for LLM */}
            <button
              title="Copy LLM-ready report to clipboard"
              onClick={() => {
                navigator.clipboard.writeText(generateLLMReport(report)).then(() => {
                  setCopied(true);
                  setTimeout(() => setCopied(false), 2000);
                });
              }}
              className="flex items-center gap-1.5 text-xs px-2.5 py-1.5 rounded-lg border border-slate-700 text-slate-400 hover:text-slate-200 hover:border-slate-500 transition-colors"
            >
              {copied ? (
                <><svg className="w-3.5 h-3.5 text-green-400" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2.5}><path strokeLinecap="round" strokeLinejoin="round" d="M5 13l4 4L19 7" /></svg><span className="text-green-400">Copied</span></>
              ) : (
                <><svg className="w-3.5 h-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}><path strokeLinecap="round" strokeLinejoin="round" d="M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z" /></svg>Copy</>
              )}
            </button>

            {/* Export for AI */}
            <button
              title="Download LLM-ready report as Markdown"
              onClick={() => downloadLLMReport(report)}
              className="flex items-center gap-1.5 text-xs px-2.5 py-1.5 rounded-lg bg-indigo-600/20 border border-indigo-500/40 text-indigo-300 hover:bg-indigo-600/30 hover:text-indigo-200 transition-colors"
            >
              <svg className="w-3.5 h-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
                <path strokeLinecap="round" strokeLinejoin="round" d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z" />
              </svg>
              Export for AI
            </button>
          </div>
        </div>
      </div>

      <div className="max-w-5xl mx-auto px-4 py-8">
        {/* Score overview */}
        <div className="flex flex-col sm:flex-row items-center gap-6 mb-10 bg-slate-900 border border-slate-800 rounded-2xl p-6">
          <ScoreGauge score={report.overallScore} />

          <div className="flex-1 space-y-3 text-center sm:text-left">
            <div>
              <h1 className="text-xl font-bold text-slate-100 break-all">{hostname}</h1>
              <p className="text-sm text-slate-400 mt-1">{report.url}</p>
            </div>

            <div className="flex items-center gap-4 justify-center sm:justify-start">
              <span className="text-sm text-green-400 font-medium">{passes} passed</span>
              <span className="text-slate-700">·</span>
              <span className="text-sm text-amber-400 font-medium">{warns} warnings</span>
              <span className="text-slate-700">·</span>
              <span className="text-sm text-red-400 font-medium">{fails} failed</span>
            </div>

            {report.tlsInfo && (
              <p className="text-xs text-slate-500">
                {report.tlsInfo.protocol}
                {report.tlsInfo.cipherStandardName || report.tlsInfo.cipherName
                  ? ` · ${report.tlsInfo.cipherStandardName || report.tlsInfo.cipherName}`
                  : ''}
              </p>
            )}

            {report.certInfo && (
              <p className="text-xs text-slate-500">
                Certificate: {report.certInfo.issuer.O ?? report.certInfo.issuer.CN ?? 'unknown issuer'}
                {' · '}
                <span className={scoreColor(report.certInfo.daysUntilExpiry > 30 ? 100 : report.certInfo.daysUntilExpiry > 14 ? 60 : 0)}>
                  expires in {report.certInfo.daysUntilExpiry} days
                </span>
              </p>
            )}

            <p className="text-xs text-slate-600">
              Scanned {new Date(report.scannedAt).toLocaleString()}
            </p>
          </div>
        </div>

        {/* Findings by category */}
        {CATEGORIES.map(cat => (
          <CategorySection
            key={cat.key}
            title={cat.title}
            icon={cat.icon}
            results={grouped[cat.key] ?? []}
          />
        ))}

        <footer className="text-center text-xs text-slate-700 mt-8 pb-4">
          Results reflect a single HTTP GET request at the time of scanning. Dynamic content, authenticated pages, and POST endpoints are not assessed.
        </footer>
      </div>
    </main>
  );
}

// Outer component — provides Suspense boundary required by useSearchParams
export default function ResultsPage() {
  return (
    <Suspense fallback={<LoadingSpinner />}>
      <ResultsContent />
    </Suspense>
  );
}
