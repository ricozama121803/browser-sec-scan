"use client";

const CHECKS = [
  // transport (indigo)
  { icon: "🔒", label: "HTTPS",            color: "bg-indigo-500/10 text-indigo-300 border-indigo-500/25" },
  { icon: "↗️",  label: "HTTP→HTTPS",       color: "bg-indigo-500/10 text-indigo-300 border-indigo-500/25" },
  { icon: "🔐", label: "TLS Version",       color: "bg-indigo-500/10 text-indigo-300 border-indigo-500/25" },
  { icon: "🔑", label: "Cipher Suite",      color: "bg-indigo-500/10 text-indigo-300 border-indigo-500/25" },
  { icon: "📜", label: "Cert Valid",        color: "bg-indigo-500/10 text-indigo-300 border-indigo-500/25" },
  { icon: "📅", label: "Cert Expiry",       color: "bg-indigo-500/10 text-indigo-300 border-indigo-500/25" },
  { icon: "⛓️", label: "Redirects",         color: "bg-indigo-500/10 text-indigo-300 border-indigo-500/25" },
  // headers (cyan)
  { icon: "🛡️", label: "HSTS",              color: "bg-cyan-500/10 text-cyan-300 border-cyan-500/25" },
  { icon: "🔏", label: "CSP",               color: "bg-cyan-500/10 text-cyan-300 border-cyan-500/25" },
  { icon: "🖼️", label: "Framing",           color: "bg-cyan-500/10 text-cyan-300 border-cyan-500/25" },
  { icon: "📋", label: "MIME Sniff",        color: "bg-cyan-500/10 text-cyan-300 border-cyan-500/25" },
  { icon: "🔗", label: "Referrer",          color: "bg-cyan-500/10 text-cyan-300 border-cyan-500/25" },
  { icon: "🎛️", label: "Permissions",       color: "bg-cyan-500/10 text-cyan-300 border-cyan-500/25" },
  { icon: "🌐", label: "COOP",              color: "bg-cyan-500/10 text-cyan-300 border-cyan-500/25" },
  // cookies (amber)
  { icon: "🍪", label: "Secure Flag",       color: "bg-amber-500/10 text-amber-300 border-amber-500/25" },
  { icon: "🔓", label: "HttpOnly",          color: "bg-amber-500/10 text-amber-300 border-amber-500/25" },
  { icon: "🚧", label: "SameSite",          color: "bg-amber-500/10 text-amber-300 border-amber-500/25" },
  // cors (rose)
  { icon: "🌐", label: "CORS",              color: "bg-rose-500/10 text-rose-300 border-rose-500/25" },
  // source (violet)
  { icon: "🔗", label: "SRI Hashes",        color: "bg-violet-500/10 text-violet-300 border-violet-500/25" },
  { icon: "🔀", label: "Mixed Content",     color: "bg-violet-500/10 text-violet-300 border-violet-500/25" },
  { icon: "⚡", label: "Unsafe JS",         color: "bg-violet-500/10 text-violet-300 border-violet-500/25" },
  { icon: "📦", label: "Libraries",         color: "bg-violet-500/10 text-violet-300 border-violet-500/25" },
  { icon: "🕵️", label: "Secrets",           color: "bg-violet-500/10 text-violet-300 border-violet-500/25" },
  { icon: "📄", label: "Meta CSP",          color: "bg-violet-500/10 text-violet-300 border-violet-500/25" },
  { icon: "🖱️", label: "Inline Events",     color: "bg-violet-500/10 text-violet-300 border-violet-500/25" },
  { icon: "📤", label: "Ext. Form Actions", color: "bg-violet-500/10 text-violet-300 border-violet-500/25" },
  // dns (teal)
  { icon: "🛡️", label: "CAA Records",       color: "bg-teal-500/10 text-teal-300 border-teal-500/25" },
  { icon: "📧", label: "SPF Record",        color: "bg-teal-500/10 text-teal-300 border-teal-500/25" },
  { icon: "📨", label: "DMARC Record",      color: "bg-teal-500/10 text-teal-300 border-teal-500/25" },
  // disclosure (orange)
  { icon: "🖥️", label: "Server Version",    color: "bg-orange-500/10 text-orange-300 border-orange-500/25" },
  { icon: "🏗️", label: "Tech Stack",        color: "bg-orange-500/10 text-orange-300 border-orange-500/25" },
  { icon: "📡", label: "HTTP TRACE",        color: "bg-orange-500/10 text-orange-300 border-orange-500/25" },
  { icon: "🗂️", label: ".git Exposure",     color: "bg-orange-500/10 text-orange-300 border-orange-500/25" },
  { icon: "🔑", label: ".env Exposure",     color: "bg-orange-500/10 text-orange-300 border-orange-500/25" },
  { icon: "📋", label: "security.txt",      color: "bg-orange-500/10 text-orange-300 border-orange-500/25" },
] as const;

// 35 checks — split roughly evenly
const ROW1 = CHECKS.slice(0, 18);
const ROW2 = CHECKS.slice(18);

function Badge({ icon, label, color }: { icon: string; label: string; color: string }) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full border text-xs font-medium whitespace-nowrap mx-1.5 ${color}`}
    >
      <span className="text-sm leading-none">{icon}</span>
      {label}
    </span>
  );
}

type CheckBadge = { icon: string; label: string; color: string };

function MarqueeRow({
  items,
  direction,
}: {
  items: readonly CheckBadge[];
  direction: "left" | "right";
}) {
  // Duplicate so the strip is seamlessly longer than the viewport
  const doubled = [...items, ...items, ...items, ...items];
  return (
    <div className="overflow-hidden w-full">
      <div
        className={direction === "left" ? "animate-marquee-left" : "animate-marquee-right"}
        style={{ display: "flex", width: "max-content" }}
      >
        {doubled.map((c, i) => (
          <Badge key={i} icon={c.icon} label={c.label} color={c.color} />
        ))}
      </div>
    </div>
  );
}

export function CheckMarquee() {
  return (
    <div className="marquee-pause w-full space-y-2 py-2">
      <MarqueeRow items={ROW1} direction="left" />
      <MarqueeRow items={ROW2} direction="right" />
    </div>
  );
}
