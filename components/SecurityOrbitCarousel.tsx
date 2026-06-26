"use client";

import React from "react";
import { motion, AnimatePresence } from "framer-motion";
import { ScanForm } from "./ScanForm";

// ─── Check data ───────────────────────────────────────────────────────────────

type Category = "transport" | "headers" | "cookies" | "cors" | "source";

interface Check {
  id: string;
  label: string;
  icon: string;
  category: Category;
  brief: string;
}

const CHECKS: Check[] = [
  { id: "https-scheme",            label: "HTTPS",          icon: "🔒", category: "transport", brief: "Verifies the site is served over HTTPS" },
  { id: "http-redirect",           label: "HTTP→HTTPS",     icon: "↗️", category: "transport", brief: "Checks HTTP automatically redirects to HTTPS" },
  { id: "tls-version",             label: "TLS Version",    icon: "🔐", category: "transport", brief: "Ensures TLS 1.2+ is in use (TLS 1.3 preferred)" },
  { id: "tls-cipher",              label: "Cipher Suite",   icon: "🔑", category: "transport", brief: "Validates forward-secrecy & AEAD cipher suites" },
  { id: "cert-validity",           label: "Cert Valid",     icon: "📜", category: "transport", brief: "Confirms certificate is signed by a trusted CA" },
  { id: "cert-expiry",             label: "Cert Expiry",    icon: "📅", category: "transport", brief: "Checks certificate expiry with 60-day warning" },
  { id: "redirect-chain",          label: "Redirects",      icon: "⛓️", category: "transport", brief: "Detects HTTPS→HTTP downgrades in redirect chains" },
  { id: "hsts",                    label: "HSTS",           icon: "🛡️", category: "headers",   brief: "Strict-Transport-Security max-age & preload" },
  { id: "csp",                     label: "CSP",            icon: "🔏", category: "headers",   brief: "Content-Security-Policy — blocks XSS vectors" },
  { id: "x-frame-options",         label: "Framing",        icon: "🖼️", category: "headers",   brief: "X-Frame-Options prevents clickjacking" },
  { id: "x-content-type-options",  label: "MIME Sniff",     icon: "📋", category: "headers",   brief: "nosniff blocks drive-by MIME-type attacks" },
  { id: "referrer-policy",         label: "Referrer",       icon: "🔗", category: "headers",   brief: "Prevents URL leakage to third-party origins" },
  { id: "permissions-policy",      label: "Permissions",    icon: "🎛️", category: "headers",   brief: "Restricts camera, mic, geolocation access" },
  { id: "coop",                    label: "COOP",           icon: "🌐", category: "headers",   brief: "Cross-Origin-Opener-Policy — Spectre mitigation" },
  { id: "cookie-secure",           label: "Secure Flag",    icon: "🍪", category: "cookies",   brief: "Cookies must carry the Secure attribute" },
  { id: "cookie-httponly",         label: "HttpOnly",       icon: "🔓", category: "cookies",   brief: "HttpOnly blocks JS cookie theft via XSS" },
  { id: "cookie-samesite",         label: "SameSite",       icon: "🚧", category: "cookies",   brief: "SameSite=Strict/Lax prevents CSRF attacks" },
  { id: "cors-policy",             label: "CORS",           icon: "🌍", category: "cors",      brief: "Access-Control-Allow-Origin scope analysis" },
  // Source analysis checks
  { id: "sri",                     label: "SRI Hashes",     icon: "🔗", category: "source",    brief: "External scripts/styles must have integrity hashes" },
  { id: "mixed-content",           label: "Mixed Content",  icon: "🔀", category: "source",    brief: "Detects HTTP resources loaded on an HTTPS page" },
  { id: "dangerous-js",            label: "Unsafe JS",      icon: "⚡", category: "source",    brief: "Scans inline scripts for eval(), innerHTML, document.write()" },
  { id: "js-libraries",            label: "Libraries",      icon: "📦", category: "source",    brief: "Fingerprints jQuery, Bootstrap etc. and flags CVEs" },
  { id: "sensitive-exposure",      label: "Secrets",        icon: "🕵️", category: "source",    brief: "Scans source for hardcoded API keys and tokens" },
  { id: "meta-csp",                label: "Meta CSP",       icon: "📄", category: "source",    brief: "CSP via HTTP header is stronger than a <meta> tag" },
];

const CATEGORY_COLORS: Record<Category, { ring: string; badge: string; dot: string }> = {
  transport: { ring: "border-indigo-500/40",  badge: "bg-indigo-500/15 text-indigo-300 border-indigo-500/30",  dot: "bg-indigo-400"  },
  headers:   { ring: "border-cyan-500/40",    badge: "bg-cyan-500/15 text-cyan-300 border-cyan-500/30",        dot: "bg-cyan-400"    },
  cookies:   { ring: "border-amber-500/40",   badge: "bg-amber-500/15 text-amber-300 border-amber-500/30",     dot: "bg-amber-400"   },
  cors:      { ring: "border-rose-500/40",    badge: "bg-rose-500/15 text-rose-300 border-rose-500/30",        dot: "bg-rose-400"    },
  source:    { ring: "border-violet-500/40", badge: "bg-violet-500/15 text-violet-300 border-violet-500/30",  dot: "bg-violet-400"  },
};

// ─── Mobile hook ──────────────────────────────────────────────────────────────

function useIsMobile(bp = 768): boolean {
  const [mobile, setMobile] = React.useState(false);
  React.useEffect(() => {
    const check = () => setMobile(window.innerWidth < bp);
    check();
    window.addEventListener("resize", check);
    return () => window.removeEventListener("resize", check);
  }, [bp]);
  return mobile;
}

// ─── Main component ───────────────────────────────────────────────────────────

export function SecurityOrbitCarousel() {
  const [activeIdx, setActiveIdx] = React.useState(0);
  const [paused, setPaused]       = React.useState(false);
  const isMobile                  = useIsMobile();

  const orbitR    = isMobile ? 195 : 300;
  const nodeSize  = isMobile ? 54  : 68;
  const total     = CHECKS.length;

  const getAngle = React.useCallback(
    (i: number) => ((i - activeIdx) * (360 / total) - 90),
    [activeIdx, total]
  );

  const next = React.useCallback(() => setActiveIdx(i => (i + 1) % total), [total]);
  const prev = React.useCallback(() => setActiveIdx(i => (i - 1 + total) % total), [total]);

  // Auto-advance
  React.useEffect(() => {
    if (paused) return;
    const t = setInterval(next, 2800);
    return () => clearInterval(t);
  }, [paused, next]);

  // Keyboard nav
  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "ArrowRight") next();
      if (e.key === "ArrowLeft")  prev();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [next, prev]);

  const active  = CHECKS[activeIdx];
  const colors  = CATEGORY_COLORS[active.category];
  const canvasW = (orbitR + nodeSize / 2 + 4) * 2;

  return (
    <section
      className="flex flex-col items-center gap-0 w-full select-none"
      onMouseEnter={() => setPaused(true)}
      onMouseLeave={() => setPaused(false)}
    >
      {/* ── Orbit canvas ── */}
      <div
        className="relative flex items-center justify-center"
        style={{ width: canvasW, height: canvasW }}
      >
        {/* Orbit ring */}
        <div
          className={`absolute rounded-full border ${colors.ring} transition-colors duration-700`}
          style={{
            width:  orbitR * 2,
            height: orbitR * 2,
            top: "50%", left: "50%",
            transform: "translate(-50%, -50%)",
          }}
        />

        {/* Center: scan form */}
        <div className="z-20 flex flex-col items-center gap-3 px-2" style={{ width: isMobile ? 260 : 340 }}>
          <ScanForm />
        </div>

        {/* Orbiting check nodes */}
        {CHECKS.map((check, i) => {
          const angle   = getAngle(i);
          const rad     = (angle * Math.PI) / 180;
          const x       = Math.cos(rad) * orbitR;
          const y       = Math.sin(rad) * orbitR;
          const isActive = i === activeIdx;
          const nc      = CATEGORY_COLORS[check.category];

          return (
            <motion.button
              key={check.id}
              animate={{ x, y, scale: isActive ? 1.15 : 1, opacity: isActive ? 1 : 0.65 }}
              transition={{ type: "spring", stiffness: 180, damping: 22 }}
              style={{
                position:  "absolute",
                width:     nodeSize,
                height:    nodeSize,
                top:       `calc(50% - ${nodeSize / 2}px)`,
                left:      `calc(50% - ${nodeSize / 2}px)`,
                zIndex:    isActive ? 30 : 10,
              }}
              onClick={() => { setActiveIdx(i); setPaused(true); }}
              whileTap={{ scale: 0.9 }}
              aria-label={check.label}
            >
              <div
                className={`w-full h-full rounded-full flex flex-col items-center justify-center gap-0.5 border transition-all duration-300 ${
                  isActive
                    ? `${nc.badge} border-opacity-100 shadow-lg shadow-black/30`
                    : "bg-slate-800/80 border-slate-700/60 hover:border-slate-500"
                }`}
              >
                <span className="text-lg leading-none">{check.icon}</span>
                <span className={`text-[9px] font-semibold leading-tight text-center px-0.5 ${isActive ? "" : "text-slate-400"}`}>
                  {check.label}
                </span>
              </div>
            </motion.button>
          );
        })}
      </div>

      {/* ── Active check info strip ── */}
      <div className="w-full max-w-sm -mt-4 z-10">
        <AnimatePresence mode="wait">
          <motion.div
            key={active.id}
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -6 }}
            transition={{ duration: 0.25 }}
            className={`flex items-center gap-3 rounded-xl px-4 py-2.5 border ${colors.badge} transition-colors duration-500`}
          >
            <span className="text-xl shrink-0">{active.icon}</span>
            <div className="min-w-0">
              <p className="text-xs font-bold truncate">{active.label}</p>
              <p className="text-xs opacity-75 leading-snug">{active.brief}</p>
            </div>
            <span className={`ml-auto shrink-0 w-1.5 h-1.5 rounded-full ${colors.dot}`} />
          </motion.div>
        </AnimatePresence>

        {/* Progress dots */}
        <div className="flex justify-center gap-1 mt-3 flex-wrap px-2">
          {CHECKS.map((_, i) => {
            const dc = CATEGORY_COLORS[CHECKS[i].category];
            return (
              <motion.button
                key={i}
                onClick={() => { setActiveIdx(i); setPaused(true); }}
                animate={{ scale: i === activeIdx ? 1.5 : 1 }}
                transition={{ type: "spring", stiffness: 400, damping: 20 }}
                className={`w-1.5 h-1.5 rounded-full transition-colors duration-300 ${
                  i === activeIdx ? dc.dot : "bg-slate-700"
                }`}
                aria-label={`Go to ${CHECKS[i].label}`}
              />
            );
          })}
        </div>

        {/* Category legend */}
        <div className="flex justify-center gap-3 mt-3 flex-wrap">
          {(Object.entries(CATEGORY_COLORS) as [Category, typeof CATEGORY_COLORS[Category]][]).map(([cat, c]) => (
            <div key={cat} className="flex items-center gap-1">
              <span className={`w-1.5 h-1.5 rounded-full ${c.dot}`} />
              <span className="text-[10px] text-slate-500 capitalize">{cat}</span>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}
