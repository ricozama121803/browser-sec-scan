'use client';
import { useState } from 'react';
import type { ScanResult } from '@/types/scan';

const STATUS = {
  pass: { label: 'PASS', bg: 'bg-green-500/10', text: 'text-green-400', border: 'border-green-500/20' },
  warn: { label: 'WARN', bg: 'bg-amber-500/10', text: 'text-amber-400', border: 'border-amber-500/20' },
  fail: { label: 'FAIL', bg: 'bg-red-500/10',   text: 'text-red-400',   border: 'border-red-500/20'   },
  info: { label: 'INFO', bg: 'bg-blue-500/10',  text: 'text-blue-400',  border: 'border-blue-500/20'  },
} as const;

const BAR_COLOR = (score: number) =>
  score >= 90 ? 'bg-green-500' : score >= 70 ? 'bg-lime-500' : score >= 50 ? 'bg-amber-500' : 'bg-red-500';

export function FindingRow({ result }: { result: ScanResult }) {
  const [open, setOpen] = useState(false);
  const cfg = STATUS[result.status];

  return (
    <div className={`border rounded-lg mb-2 ${cfg.border} bg-slate-900/60`}>
      <button
        onClick={() => setOpen(o => !o)}
        className="w-full flex items-center gap-3 px-4 py-3 text-left hover:bg-slate-800/50 transition-colors rounded-lg"
      >
        <span className={`shrink-0 px-2 py-0.5 rounded text-xs font-mono font-bold ${cfg.bg} ${cfg.text}`}>
          {cfg.label}
        </span>

        <div className="shrink-0 w-10 h-1.5 bg-slate-700 rounded-full overflow-hidden">
          <div
            className={`h-full rounded-full ${BAR_COLOR(result.score)}`}
            style={{ width: `${result.score}%` }}
          />
        </div>

        <span className="flex-1 text-sm font-medium text-slate-200 truncate">{result.name}</span>

        {result.owasp && (
          <span className="shrink-0 text-xs text-slate-600 hidden sm:block">
            {result.owasp.split(' - ')[0]}
          </span>
        )}

        <svg
          className={`shrink-0 w-4 h-4 text-slate-500 transition-transform duration-200 ${open ? 'rotate-180' : ''}`}
          fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}
        >
          <path strokeLinecap="round" strokeLinejoin="round" d="M19 9l-7 7-7-7" />
        </svg>
      </button>

      {open && (
        <div className="px-4 pb-4 pt-3 border-t border-slate-800 space-y-3">
          <p className="text-xs text-slate-400 leading-relaxed">{result.description}</p>

          <div>
            <p className="text-xs font-semibold text-slate-300 mb-1">Finding</p>
            <p className="text-xs text-slate-400 whitespace-pre-wrap leading-relaxed">{result.details}</p>
          </div>

          {result.rawValue && result.rawValue !== 'absent' && (
            <div>
              <p className="text-xs font-semibold text-slate-300 mb-1">Observed Value</p>
              <code className="text-xs bg-slate-800 text-slate-300 rounded px-2 py-1.5 block break-all leading-relaxed">
                {result.rawValue}
              </code>
            </div>
          )}

          <div>
            <p className="text-xs font-semibold text-red-400 mb-1">Security Risk</p>
            <p className="text-xs text-slate-400 leading-relaxed">{result.risk}</p>
          </div>

          <div>
            <p className="text-xs font-semibold text-green-400 mb-1">Remediation</p>
            <p className="text-xs text-slate-400 whitespace-pre-wrap leading-relaxed">{result.remediation}</p>
          </div>

          {result.owasp && (
            <p className="text-xs text-slate-600">
              Reference:{' '}
              {(() => {
                const code = result.owasp.match(/A\d{2}:\d{4}/)?.[0];
                const urls: Record<string, string> = {
                  'A01:2021': 'https://owasp.org/Top10/A01_2021-Broken_Access_Control/',
                  'A02:2021': 'https://owasp.org/Top10/A02_2021-Cryptographic_Failures/',
                  'A03:2021': 'https://owasp.org/Top10/A03_2021-Injection/',
                  'A04:2021': 'https://owasp.org/Top10/A04_2021-Insecure_Design/',
                  'A05:2021': 'https://owasp.org/Top10/A05_2021-Security_Misconfiguration/',
                  'A06:2021': 'https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/',
                  'A07:2021': 'https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/',
                  'A08:2021': 'https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/',
                  'A09:2021': 'https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/',
                  'A10:2021': 'https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_(SSRF)/',
                };
                const url = code ? urls[code] : undefined;
                return url ? (
                  <a
                    href={url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-indigo-400 hover:text-indigo-300 underline underline-offset-2 transition-colors"
                    onClick={e => e.stopPropagation()}
                  >
                    {result.owasp}
                  </a>
                ) : result.owasp;
              })()}
            </p>
          )}
        </div>
      )}
    </div>
  );
}
