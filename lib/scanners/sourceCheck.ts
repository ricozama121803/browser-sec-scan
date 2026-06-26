import type { ScanResult, ScanContext } from '@/types/scan';

// ─── HTML parsing helpers ─────────────────────────────────────────────────────

function extractInlineScripts(html: string): string {
  return [...html.matchAll(/<script(?![^>]*\bsrc\b)[^>]*>([\s\S]*?)<\/script>/gi)]
    .map(m => m[1])
    .join('\n');
}

interface ExternalResource { url: string; integrity?: string }

function extractExternalScripts(html: string): ExternalResource[] {
  return [...html.matchAll(/<script([^>]*)>/gi)]
    .map((m): ExternalResource | null => {
      const attrs = m[1];
      const src = attrs.match(/src=["']([^"']+)["']/i)?.[1];
      if (!src) return null;
      const integrity = attrs.match(/integrity=["']([^"']+)["']/i)?.[1];
      return { url: src, integrity };
    })
    .filter((x): x is ExternalResource => x !== null);
}

function extractExternalStyles(html: string): ExternalResource[] {
  return [...html.matchAll(/<link([^>]*)>/gi)]
    .map((m): ExternalResource | null => {
      const attrs = m[1];
      if (!/rel=["']stylesheet["']/i.test(attrs)) return null;
      const href = attrs.match(/href=["']([^"']+)["']/i)?.[1];
      if (!href) return null;
      const integrity = attrs.match(/integrity=["']([^"']+)["']/i)?.[1];
      return { url: href, integrity };
    })
    .filter((x): x is ExternalResource => x !== null);
}

function isExternal(url: string, hostname: string): boolean {
  if (!url.startsWith('http://') && !url.startsWith('https://') && !url.startsWith('//')) return false;
  try {
    const parsed = new URL(url.startsWith('//') ? `https:${url}` : url);
    return parsed.hostname !== hostname;
  } catch { return false; }
}

// ─── 1. Subresource Integrity ─────────────────────────────────────────────────

export function checkSRI(html: string, hostname: string): ScanResult {
  const scripts = extractExternalScripts(html).filter(r => isExternal(r.url, hostname));
  const styles  = extractExternalStyles(html).filter(r => isExternal(r.url, hostname));
  const all     = [...scripts.map(r => ({ ...r, type: 'script' })), ...styles.map(r => ({ ...r, type: 'style' }))];

  if (all.length === 0) {
    return {
      id: 'sri', name: 'Subresource Integrity (SRI)',
      category: 'source', status: 'pass', score: 100, weight: 8,
      description: 'SRI hashes ensure CDN-hosted scripts/styles have not been tampered with.',
      details: 'No external scripts or stylesheets detected — SRI is not needed.',
      risk: 'No external resources to verify.',
      owasp: 'A08:2021 - Software and Data Integrity Failures',
      remediation: 'No action needed.',
    };
  }

  const missing = all.filter(r => !r.integrity);
  if (missing.length === 0) {
    return {
      id: 'sri', name: 'Subresource Integrity (SRI)',
      category: 'source', status: 'pass', score: 100, weight: 8,
      description: 'SRI hashes ensure CDN-hosted scripts/styles have not been tampered with.',
      details: `All ${all.length} external resource${all.length > 1 ? 's have' : ' has'} an SRI integrity hash. ✓`,
      risk: 'CDN resources are integrity-verified.',
      owasp: 'A08:2021 - Software and Data Integrity Failures',
      remediation: 'No action needed.',
      rawValue: `${all.length} external resources, all with SRI`,
    };
  }

  const score  = Math.round(((all.length - missing.length) / all.length) * 100);
  const status = missing.length === all.length ? 'fail' : 'warn';
  const preview = missing.slice(0, 5).map(r => `• [${r.type}] ${r.url.substring(0, 90)}`).join('\n');

  return {
    id: 'sri', name: 'Subresource Integrity (SRI)',
    category: 'source', status, score, weight: 8,
    description: 'SRI hashes ensure CDN-hosted scripts/styles have not been tampered with.',
    details: `${missing.length} of ${all.length} external resources lack an integrity hash:\n${preview}${missing.length > 5 ? `\n  …and ${missing.length - 5} more` : ''}`,
    risk: 'A compromised or malicious CDN can serve modified scripts that run with full DOM access on your page — SRI prevents this.',
    owasp: 'A08:2021 - Software and Data Integrity Failures',
    remediation: 'Generate SRI hashes with https://www.srihash.org/ and add them:\n<script src="..." integrity="sha384-..." crossorigin="anonymous"></script>',
    rawValue: `${all.length} external resources, ${missing.length} missing SRI`,
  };
}

// ─── 2. Mixed content ─────────────────────────────────────────────────────────

export function checkMixedContent(html: string, isHttps: boolean): ScanResult {
  if (!isHttps) {
    return {
      id: 'mixed-content', name: 'Mixed Content',
      category: 'source', status: 'info', score: 100, weight: 6,
      description: 'Mixed content loads HTTP resources on an HTTPS page.',
      details: 'Site is not HTTPS — mixed content check is not applicable.',
      risk: 'N/A',
      owasp: 'A02:2021 - Cryptographic Failures',
      remediation: 'Enable HTTPS first.',
    };
  }

  const httpScripts = [...html.matchAll(/<script[^>]+src=["'](http:\/\/[^"']+)["']/gi)].map(m => m[1]);
  const httpStyles  = [...html.matchAll(/<link[^>]+href=["'](http:\/\/[^"']+)["'][^>]*rel=["']stylesheet["']|<link[^>]+rel=["']stylesheet["'][^>]+href=["'](http:\/\/[^"']+)["']/gi)].map(m => m[1] ?? m[2]);
  const httpIframes = [...html.matchAll(/<iframe[^>]+src=["'](http:\/\/[^"']+)["']/gi)].map(m => m[1]);
  const httpImages  = [...html.matchAll(/<img[^>]+src=["'](http:\/\/[^"']+)["']/gi)].map(m => m[1]);

  const active  = [...httpScripts, ...httpStyles, ...httpIframes].filter(Boolean);
  const passive = httpImages;
  const all     = [...active, ...passive];

  if (all.length === 0) {
    return {
      id: 'mixed-content', name: 'Mixed Content',
      category: 'source', status: 'pass', score: 100, weight: 6,
      description: 'Mixed content loads HTTP resources on an HTTPS page.',
      details: 'No HTTP resources detected in the page HTML.',
      risk: 'No mixed content found.',
      owasp: 'A02:2021 - Cryptographic Failures',
      remediation: 'No action needed.',
    };
  }

  const status = active.length > 0 ? 'fail' : 'warn';
  const score  = active.length > 0 ? 0 : 40;
  const lines  = [
    active.length  > 0 ? `Active (scripts/styles/iframes): ${active.length}` : '',
    passive.length > 0 ? `Passive (images): ${passive.length}` : '',
    '',
    ...all.slice(0, 5).map(u => `• ${u.substring(0, 100)}`),
    all.length > 5 ? `  …and ${all.length - 5} more` : '',
  ].filter(Boolean);

  return {
    id: 'mixed-content', name: 'Mixed Content',
    category: 'source', status, score, weight: 6,
    description: 'Mixed content loads HTTP resources on an HTTPS page.',
    details: lines.join('\n'),
    risk: active.length > 0
      ? 'Active mixed content (scripts, stylesheets) is blocked by modern browsers and can be injected with malicious code by a network attacker.'
      : 'Passive mixed content (images) degrades the HTTPS guarantee and leaks page URLs to HTTP origins.',
    owasp: 'A02:2021 - Cryptographic Failures',
    remediation: 'Change all resource URLs from http:// to https://. If the resource does not support HTTPS, self-host it or find an HTTPS alternative.',
    rawValue: `${active.length} active, ${passive.length} passive mixed-content resources`,
  };
}

// ─── 3. Dangerous inline JS patterns ─────────────────────────────────────────

const JS_PATTERNS: { pattern: RegExp; label: string; high: boolean }[] = [
  { pattern: /\beval\s*\(/g,               label: 'eval() — executes arbitrary code strings',     high: true  },
  { pattern: /document\.write\s*\(/g,      label: 'document.write() — XSS injection vector',      high: true  },
  { pattern: /new\s+Function\s*\(/g,       label: 'new Function() — dynamic code execution',       high: true  },
  { pattern: /\.innerHTML\s*=/g,           label: 'innerHTML assignment — potential XSS sink',     high: false },
  { pattern: /\.outerHTML\s*=/g,           label: 'outerHTML assignment — potential XSS sink',     high: false },
  { pattern: /setTimeout\s*\(\s*["'`]/g,  label: 'setTimeout(string) — eval-equivalent',         high: false },
  { pattern: /setInterval\s*\(\s*["'`]/g, label: 'setInterval(string) — eval-equivalent',        high: false },
];

export function checkDangerousJS(html: string): ScanResult {
  const inline = extractInlineScripts(html);

  if (!inline.trim()) {
    return {
      id: 'dangerous-js', name: 'Dangerous JS Patterns',
      category: 'source', status: 'pass', score: 100, weight: 7,
      description: 'Scans inline scripts for patterns that enable or amplify XSS attacks.',
      details: 'No inline scripts detected.',
      risk: 'Nothing to evaluate.',
      owasp: 'A03:2021 - Injection',
      remediation: 'No action needed.',
    };
  }

  const found = JS_PATTERNS.flatMap(({ pattern, label, high }) => {
    const hits = (inline.match(new RegExp(pattern.source, 'g')) ?? []).length;
    return hits > 0 ? [{ label, count: hits, high }] : [];
  });

  if (found.length === 0) {
    return {
      id: 'dangerous-js', name: 'Dangerous JS Patterns',
      category: 'source', status: 'pass', score: 100, weight: 7,
      description: 'Scans inline scripts for patterns that enable or amplify XSS attacks.',
      details: 'No dangerous patterns detected in inline scripts.',
      risk: 'No high-risk patterns found.',
      owasp: 'A03:2021 - Injection',
      remediation: 'No action needed.',
    };
  }

  const hasHigh = found.some(f => f.high);
  return {
    id: 'dangerous-js', name: 'Dangerous JS Patterns',
    category: 'source',
    status: hasHigh ? 'fail' : 'warn',
    score:  hasHigh ? 20 : 55,
    weight: 7,
    description: 'Scans inline scripts for patterns that enable or amplify XSS attacks.',
    details: `${found.length} dangerous pattern type${found.length > 1 ? 's' : ''} found in inline scripts:\n${found.map(f => `• ${f.label} (${f.count}×)`).join('\n')}`,
    risk: hasHigh
      ? 'eval(), document.write(), and new Function() are common XSS amplifiers — if any user-controlled data reaches these calls, attackers can execute arbitrary JavaScript.'
      : 'innerHTML/outerHTML assignments are XSS sinks if they receive unsanitized user input.',
    owasp: 'A03:2021 - Injection',
    remediation: [
      "• Replace eval() → JSON.parse() for data, or refactor to avoid dynamic execution",
      "• Replace document.write() → DOM manipulation (createElement, appendChild)",
      "• Replace innerHTML → textContent for text, or DOMPurify.sanitize() for HTML",
      "• Remove string arguments from setTimeout/setInterval",
    ].join('\n'),
    rawValue: found.map(f => f.label.split('—')[0].trim()).join(', '),
  };
}

// ─── 4. JS library fingerprinting ─────────────────────────────────────────────

interface LibCheck {
  name: string;
  detect: RegExp;
  version: RegExp;
  isVuln: (major: number, minor: number, patch: number) => { vuln: boolean; cves: string[]; note: string };
}

const LIBS: LibCheck[] = [
  {
    name: 'jQuery',
    detect: /jquery(?:\.min)?\.js|jquery[-/@](\d)/i,
    version: /jquery[-/@v](\d+\.\d+\.?\d*)/i,
    isVuln: (major, minor) => {
      if (major < 3) return { vuln: true, cves: ['CVE-2019-11358', 'CVE-2020-11022', 'CVE-2020-11023'], note: 'jQuery 1.x/2.x has multiple XSS CVEs. Upgrade to 3.7+.' };
      if (major === 3 && minor < 5) return { vuln: true, cves: ['CVE-2020-11022', 'CVE-2020-11023'], note: 'jQuery < 3.5.0 is vulnerable to XSS via HTML manipulation. Upgrade to 3.7+.' };
      return { vuln: false, cves: [], note: 'No known critical CVEs for this version.' };
    },
  },
  {
    name: 'Bootstrap',
    detect: /bootstrap(?:\.min)?\.(?:js|css)|bootstrap[-/@](\d)/i,
    version: /bootstrap[-/@v](\d+\.\d+\.?\d*)/i,
    isVuln: (major, minor) => {
      if (major < 4 || (major === 4 && minor < 3)) return { vuln: true, cves: ['CVE-2018-14041', 'CVE-2019-8331'], note: `Bootstrap < 4.3.1 has XSS in tooltip/popover. Upgrade to 5.3+.` };
      return { vuln: false, cves: [], note: 'No known critical CVEs for this version.' };
    },
  },
  {
    name: 'AngularJS',
    detect: /angular(?:\.min)?\.js/i,
    version: /angular(?:js)?[-/@v](\d+\.\d+\.?\d*)/i,
    isVuln: (major) => {
      if (major < 2) return { vuln: true, cves: ['EOL-2021-12'], note: 'AngularJS 1.x reached End-of-Life December 2021. No security patches.' };
      return { vuln: false, cves: [], note: 'Angular 2+ detected.' };
    },
  },
  {
    name: 'Lodash',
    detect: /lodash(?:\.min)?\.js|lodash[-/@](\d)/i,
    version: /lodash[-/@v](\d+\.\d+\.?\d*)/i,
    isVuln: (major, minor, patch) => {
      if (major < 4 || (major === 4 && minor < 17) || (major === 4 && minor === 17 && patch < 21))
        return { vuln: true, cves: ['CVE-2019-10744', 'CVE-2020-8203'], note: 'Lodash < 4.17.21 is vulnerable to prototype pollution. Upgrade to 4.17.21.' };
      return { vuln: false, cves: [], note: 'No known critical CVEs for this version.' };
    },
  },
];

export function checkLibraries(html: string): ScanResult {
  const allUrls = [...html.matchAll(/(?:src|href)=["']([^"']+)["']/gi)].map(m => m[1]);

  const detected = LIBS.flatMap(lib => {
    const src = allUrls.find(u => lib.detect.test(u));
    if (!src) return [];
    const vMatch = src.match(lib.version);
    const version = vMatch?.[1] ?? null;
    const [major = 0, minor = 0, patch = 0] = (version ?? '0.0.0').split('.').map(Number);
    const { vuln, cves, note } = lib.isVuln(major, minor, patch);
    return [{ name: lib.name, version, vuln, cves, note }];
  });

  if (detected.length === 0) {
    return {
      id: 'js-libraries', name: 'JS Library Versions',
      category: 'source', status: 'info', score: 100, weight: 6,
      description: 'Detects common JS libraries and flags outdated or vulnerable versions.',
      details: 'No known JS libraries detected from script/link tags.\n(Libraries loaded dynamically or with renamed files may not be detected.)',
      risk: 'N/A',
      owasp: 'A06:2021 - Vulnerable and Outdated Components',
      remediation: 'Use a software composition analysis tool (Snyk, Dependabot) for comprehensive coverage.',
    };
  }

  const vulnLibs = detected.filter(l => l.vuln);
  const score    = vulnLibs.length === 0 ? 90 : Math.max(0, 100 - vulnLibs.length * 35);
  const status: ScanResult['status'] = vulnLibs.length > 0 ? 'fail' : 'pass';

  return {
    id: 'js-libraries', name: 'JS Library Versions',
    category: 'source', status, score, weight: 6,
    description: 'Detects common JS libraries and flags outdated or vulnerable versions.',
    details: detected.map(l =>
      `• ${l.name}${l.version ? ` v${l.version}` : ' (version unknown)'} — ${l.vuln ? '⚠ ' : '✓ '}${l.note}`
    ).join('\n'),
    risk: vulnLibs.length > 0
      ? `Vulnerable libraries: ${vulnLibs.flatMap(l => l.cves).join(', ')}`
      : 'No known vulnerable versions detected.',
    owasp: 'A06:2021 - Vulnerable and Outdated Components',
    remediation: vulnLibs.length > 0
      ? `Upgrade: ${vulnLibs.map(l => `${l.name} → latest stable`).join(', ')}.\nUse Dependabot or Snyk for automated dependency monitoring.`
      : 'Keep libraries updated. Use Dependabot or Snyk for ongoing monitoring.',
    rawValue: detected.map(l => `${l.name}${l.version ? ` v${l.version}` : ''}`).join(', '),
  };
}

// ─── 5. Sensitive data exposure ───────────────────────────────────────────────

const SECRET_PATTERNS: { label: string; re: RegExp }[] = [
  { label: 'AWS Access Key',        re: /AKIA[0-9A-Z]{16}/g },
  { label: 'Google API Key',        re: /AIza[0-9A-Za-z\-_]{35}/g },
  { label: 'GitHub Token',          re: /gh[pousr]_[A-Za-z0-9]{36,}/g },
  { label: 'Private Key PEM',       re: /-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/g },
  { label: 'Basic Auth in URL',     re: /https?:\/\/[^:/"'\s]{1,64}:[^@/"'\s]{4,64}@[^/"'\s]+/g },
  { label: 'API key/token assignment', re: /(?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|secret[_-]?key)\s*[:=]\s*["'`]([A-Za-z0-9\-_.+/]{20,80})["'`]/gi },
];

function redact(s: string): string {
  return s.length <= 8 ? '***' : `${s.slice(0, 4)}…${s.slice(-4)}`;
}

export function checkSensitiveExposure(html: string): ScanResult {
  const inline  = extractInlineScripts(html);
  const content = html + '\n' + inline;

  const hits: string[] = [];
  for (const { label, re } of SECRET_PATTERNS) {
    const matches = [...content.matchAll(new RegExp(re.source, re.flags))];
    if (matches.length > 0) {
      hits.push(`• ${label} (${matches.length} occurrence${matches.length > 1 ? 's' : ''}): ${redact(matches[0][0])}`);
    }
  }

  if (hits.length === 0) {
    return {
      id: 'sensitive-exposure', name: 'Sensitive Data in Source',
      category: 'source', status: 'pass', score: 100, weight: 9,
      description: 'Scans the page source for accidentally exposed API keys, tokens, and credentials.',
      details: 'No common credential patterns found in page source.',
      risk: 'No secrets detected. Obfuscated or dynamically-loaded secrets are not covered by this static check.',
      owasp: 'A02:2021 - Cryptographic Failures',
      remediation: 'Keep secrets in server-side environment variables. Never embed API keys in client-side code.',
    };
  }

  return {
    id: 'sensitive-exposure', name: 'Sensitive Data in Source',
    category: 'source', status: 'fail', score: 0, weight: 9,
    description: 'Scans the page source for accidentally exposed API keys, tokens, and credentials.',
    details: `Potential secrets detected in page source (values redacted):\n${hits.join('\n')}\n\nTreat these as compromised and rotate immediately.`,
    risk: 'Exposed credentials allow attackers to make authenticated API calls, access cloud resources, or exfiltrate data — often without any detectable attack trace.',
    owasp: 'A02:2021 - Cryptographic Failures',
    remediation: [
      '1. Rotate all exposed credentials immediately.',
      '2. Move secrets to server-side environment variables (never in client bundles).',
      '3. Add a secrets scanner (truffleHog, git-secrets) to your CI/CD pipeline.',
      '4. For browser-side API access, proxy requests through a server-side route.',
    ].join('\n'),
    rawValue: `${hits.length} potential secret pattern${hits.length > 1 ? 's' : ''} detected`,
  };
}

// ─── 6. CSP delivery method ───────────────────────────────────────────────────

export function checkMetaCSP(html: string, hasHttpHeaderCSP: boolean): ScanResult {
  const metaMatch =
    html.match(/<meta[^>]+http-equiv=["']Content-Security-Policy["'][^>]+content=["']([^"']+)["'][^>]*>/i) ??
    html.match(/<meta[^>]+content=["']([^"']+)["'][^>]+http-equiv=["']Content-Security-Policy["'][^>]*>/i);

  const hasMeta = metaMatch !== null;

  if (!hasMeta && hasHttpHeaderCSP) {
    return {
      id: 'meta-csp', name: 'CSP Delivery Method',
      category: 'source', status: 'pass', score: 100, weight: 4,
      description: 'CSP should be delivered via HTTP header, not a <meta> tag.',
      details: 'CSP is delivered via HTTP header only — the correct and most secure approach.',
      risk: 'No issue.',
      owasp: 'A05:2021 - Security Misconfiguration',
      remediation: 'No action needed.',
    };
  }

  if (hasMeta && !hasHttpHeaderCSP) {
    const value = metaMatch![1];
    return {
      id: 'meta-csp', name: 'CSP Delivery Method',
      category: 'source', status: 'warn', score: 40, weight: 4,
      description: 'CSP should be delivered via HTTP header, not a <meta> tag.',
      details: `CSP is set via <meta> tag only — no HTTP header CSP found.\nMeta CSP: ${value.substring(0, 120)}${value.length > 120 ? '…' : ''}`,
      risk: 'A <meta> CSP tag can be bypassed if an attacker injects content before it in the HTML. HTTP headers are processed before any page content and cannot be overridden by injected HTML.',
      owasp: 'A05:2021 - Security Misconfiguration',
      remediation: 'Move the CSP to a Content-Security-Policy HTTP response header. The meta tag can remain as a fallback but the header takes precedence and is more secure.',
      rawValue: value.substring(0, 100),
    };
  }

  if (hasMeta && hasHttpHeaderCSP) {
    return {
      id: 'meta-csp', name: 'CSP Delivery Method',
      category: 'source', status: 'pass', score: 90, weight: 4,
      description: 'CSP should be delivered via HTTP header, not a <meta> tag.',
      details: 'CSP is delivered via both HTTP header and <meta> tag. The HTTP header takes precedence.',
      risk: 'Redundant but not harmful — the HTTP header policy applies.',
      owasp: 'A05:2021 - Security Misconfiguration',
      remediation: 'The <meta> CSP is redundant — you can remove it since the HTTP header takes precedence.',
    };
  }

  // No CSP anywhere — already covered by headersCheck, just mark info
  return {
    id: 'meta-csp', name: 'CSP Delivery Method',
    category: 'source', status: 'info', score: 100, weight: 4,
    description: 'CSP should be delivered via HTTP header, not a <meta> tag.',
    details: 'No CSP found via either HTTP header or <meta> tag. Reported in Security Headers section.',
    risk: 'N/A',
    owasp: 'A05:2021 - Security Misconfiguration',
    remediation: 'Add a Content-Security-Policy HTTP response header.',
  };
}

// ─── 7. Inline event handlers ─────────────────────────────────────────────────

const EVENT_ATTR_RE = /\bon(?:click|load|error|submit|mouseover|mouseout|focus|blur|change|keydown|keyup|keypress|input|dblclick|reset|scroll|dragstart|dragend|dragenter|dragleave|dragover|drop|contextmenu|wheel)\s*=/gi;

export function checkInlineEvents(html: string): ScanResult {
  const matches = [...html.matchAll(new RegExp(EVENT_ATTR_RE.source, EVENT_ATTR_RE.flags))];

  if (matches.length === 0) {
    return {
      id: 'inline-events', name: 'Inline Event Handlers',
      category: 'source', status: 'pass', score: 100, weight: 5,
      description: 'Inline event handlers (onclick=, onload=, etc.) bypass CSP script-src nonces and allow JavaScript execution without a nonce or hash.',
      details: 'No inline event handler attributes found.',
      risk: 'No inline event handlers detected.',
      owasp: 'A03:2021 - Injection',
      remediation: 'No action needed.',
    };
  }

  const byType: Record<string, number> = {};
  for (const m of matches) {
    const key = m[0].replace(/\s*=$/, '').toLowerCase();
    byType[key] = (byType[key] ?? 0) + 1;
  }
  const summary = Object.entries(byType).sort((a, b) => b[1] - a[1])
    .map(([k, c]) => `${k} (${c}×)`).join(', ');

  return {
    id: 'inline-events', name: 'Inline Event Handlers',
    category: 'source', status: 'warn', score: 50, weight: 5,
    description: 'Inline event handlers (onclick=, onload=, etc.) bypass CSP script-src nonces and allow JavaScript execution without a nonce or hash.',
    details: `${matches.length} inline event handler attribute${matches.length > 1 ? 's' : ''} found:\n${summary}\nThese attributes execute JavaScript without requiring a CSP nonce or hash, weakening CSP enforcement.`,
    risk: 'Inline event handlers can be exploited as XSS sinks if any user-controlled data reaches them. They also prevent strict CSP policies from being enforced.',
    owasp: 'A03:2021 - Injection',
    remediation: 'Replace inline handlers with addEventListener() calls in external scripts:\n// Instead of: <button onclick="doSomething()">\n// Use: button.addEventListener("click", doSomething);\nThis allows a strict CSP with nonces rather than requiring "unsafe-hashes".',
    rawValue: `${matches.length} inline event handlers: ${summary}`,
  };
}

// ─── 8. External form actions ─────────────────────────────────────────────────

export function checkExternalForms(html: string, hostname: string): ScanResult {
  const formActions = [...html.matchAll(/<form[^>]*\baction=["']([^"']+)["'][^>]*>/gi)]
    .map(m => m[1])
    .filter((action): action is string => !!action);

  const external = formActions.filter(action => {
    if (!action.startsWith('http://') && !action.startsWith('https://') && !action.startsWith('//')) return false;
    try {
      const u = new URL(action.startsWith('//') ? `https:${action}` : action);
      return u.hostname !== hostname;
    } catch { return false; }
  });

  if (external.length === 0) {
    return {
      id: 'external-forms', name: 'External Form Actions',
      category: 'source', status: 'pass', score: 100, weight: 6,
      description: 'Forms with action attributes pointing to external domains submit user data to third-party servers — a data exfiltration or phishing vector.',
      details: formActions.length > 0
        ? `${formActions.length} form${formActions.length > 1 ? 's' : ''} found — all actions are same-origin.`
        : 'No forms with explicit action attributes found.',
      risk: 'No external form actions detected.',
      owasp: 'A03:2021 - Injection',
      remediation: 'No action needed.',
    };
  }

  const preview = external.slice(0, 5).map(u => `• ${u.substring(0, 120)}`).join('\n');
  return {
    id: 'external-forms', name: 'External Form Actions',
    category: 'source', status: 'fail', score: 0, weight: 6,
    description: 'Forms with action attributes pointing to external domains submit user data to third-party servers — a data exfiltration or phishing vector.',
    details: `${external.length} form${external.length > 1 ? 's' : ''} submit to external domains:\n${preview}${external.length > 5 ? `\n  …and ${external.length - 5} more` : ''}`,
    risk: 'Forms posting to external domains send user input (including passwords and personal data) to third-party servers. This could be a compromised payment form, injected phishing form, or accidental misconfiguration.',
    owasp: 'A03:2021 - Injection',
    remediation: 'Audit each external form action:\n1. Verify the destination is an intentional third-party service you control or trust.\n2. If unexpected, this may indicate a supply-chain compromise or page injection.\n3. Use Content-Security-Policy form-action directive to whitelist allowed form targets:\n   Content-Security-Policy: form-action \'self\' https://trusted-payment.com',
    rawValue: external.slice(0, 3).join(', '),
  };
}

// ─── Orchestrator ─────────────────────────────────────────────────────────────

export function runSourceCheck(ctx: ScanContext): ScanResult[] {
  const html = ctx.rawHtml;

  if (!html) {
    return [{
      id: 'source-unavailable', name: 'Source Analysis',
      category: 'source', status: 'info', score: 100, weight: 0,
      description: 'Page source could not be retrieved (non-HTML response or empty body).',
      details: 'Source analysis requires an HTML response body. This may be a redirect-only endpoint or non-HTML content type.',
      risk: 'N/A',
      remediation: 'Try scanning the page URL directly.',
    }];
  }

  const hasHeaderCSP = !!ctx.responseHeaders['content-security-policy'];

  return [
    checkSRI(html, ctx.hostname),
    checkMixedContent(html, ctx.isHttps),
    checkDangerousJS(html),
    checkLibraries(html),
    checkSensitiveExposure(html),
    checkMetaCSP(html, hasHeaderCSP),
    checkInlineEvents(html),
    checkExternalForms(html, ctx.hostname),
  ];
}
