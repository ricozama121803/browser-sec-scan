import { ScanForm } from '@/components/ScanForm';
import { CheckMarquee } from '@/components/CheckMarquee';

export default function HomePage() {
  return (
    <main className="h-screen flex flex-col items-center justify-center overflow-hidden px-4">
      {/* Hero text — compact */}
      <div className="text-center space-y-2 mb-6 max-w-2xl w-full">
        <div className="inline-flex items-center gap-2 bg-indigo-500/10 border border-indigo-500/20 rounded-full px-3 py-1 text-xs text-indigo-400">
          <span className="w-1.5 h-1.5 rounded-full bg-indigo-400 animate-pulse shrink-0" />
          35 security checks · OWASP-referenced · server-side
        </div>

        <h1 className="text-3xl sm:text-4xl font-bold tracking-tight leading-tight">
          Browser Security{' '}
          <span className="text-transparent bg-clip-text bg-gradient-to-r from-indigo-400 to-cyan-400">
            Scanner
          </span>
        </h1>

        <p className="text-slate-400 text-sm">
          Paste any public URL — get a full HTTPS, TLS, headers, cookies &amp; source code security report in seconds.
        </p>
      </div>

      {/* Scan input — centrepiece */}
      <div className="w-full max-w-2xl mb-8">
        <ScanForm />
      </div>

      {/* Marquee: the 24 checks scrolling past */}
      <div className="w-full max-w-4xl">
        <p className="text-xs text-slate-600 text-center mb-2 tracking-wide uppercase">
          What gets checked
        </p>
        <CheckMarquee />
      </div>

      {/* Footer */}
      <p className="mt-6 text-xs text-slate-600 text-center">
        Only public internet hosts are scanned · Private IPs are blocked
        {' · '}
        <a href="/crawl" className="text-indigo-500 hover:text-indigo-400 transition-colors">
          Deep Scan →
        </a>
      </p>
    </main>
  );
}
