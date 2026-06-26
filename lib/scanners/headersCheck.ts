import type { ScanResult, ScanContext } from '@/types/scan';

function header(headers: Record<string, string | string[]>, name: string): string | undefined {
  const val = headers[name.toLowerCase()];
  if (Array.isArray(val)) return val[0];
  return val;
}

function checkHSTS(value: string | undefined): ScanResult {
  if (!value) {
    return {
      id: 'hsts', name: 'Strict-Transport-Security (HSTS)',
      category: 'transport', status: 'fail', score: 0, weight: 10,
      description: 'HSTS instructs browsers to only connect via HTTPS for a defined period.',
      details: 'HSTS header is missing. Browsers will allow HTTP connections.',
      risk: 'Without HSTS, users are vulnerable to SSL stripping attacks that downgrade HTTPS to HTTP without the user noticing.',
      owasp: 'A02:2021 - Cryptographic Failures',
      remediation: 'Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload',
      rawValue: 'absent',
    };
  }

  const maxAgeMatch = value.match(/max-age=(\d+)/i);
  const maxAge = maxAgeMatch ? parseInt(maxAgeMatch[1], 10) : 0;
  const hasSubDomains = /includesubdomains/i.test(value);
  const hasPreload = /preload/i.test(value);

  let score: number;
  let details: string;

  if (maxAge === 0) {
    score = 0;
    details = 'HSTS is present but max-age=0 effectively disables it.';
  } else if (maxAge < 2592000) {
    score = 30;
    details = `HSTS max-age is ${maxAge}s (${Math.round(maxAge / 86400)} days). Minimum recommended is 1 year (31536000s).`;
  } else if (maxAge < 31536000) {
    score = 60;
    details = `HSTS max-age is ${Math.round(maxAge / 86400)} days. 1 year (31536000s) is recommended.`;
  } else {
    score = 80;
    if (hasSubDomains) score += 10;
    if (hasPreload) score += 10;
    const notes: string[] = [];
    if (!hasSubDomains) notes.push('missing includeSubDomains');
    if (!hasPreload) notes.push('not preload-eligible');
    details = `HSTS max-age=${maxAge}s${hasSubDomains ? ', includeSubDomains' : ''}${hasPreload ? ', preload' : ''}${notes.length ? ` (${notes.join('; ')})` : ''}`;
  }

  const status = score >= 90 ? 'pass' : score >= 50 ? 'warn' : 'fail';
  return {
    id: 'hsts', name: 'Strict-Transport-Security (HSTS)',
    category: 'transport', status, score, weight: 10,
    description: 'HSTS instructs browsers to only connect via HTTPS for a defined period.',
    details, rawValue: value,
    risk: score < 80
      ? 'Insufficient HSTS leaves users vulnerable to SSL stripping on their first HTTP request.'
      : 'Strong HSTS configuration.',
    owasp: 'A02:2021 - Cryptographic Failures',
    remediation: score < 100
      ? 'Set: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload\nEnsure all subdomains serve HTTPS before adding includeSubDomains.'
      : 'No action needed.',
  };
}

function checkCSP(value: string | undefined): ScanResult {
  if (!value) {
    return {
      id: 'csp', name: 'Content-Security-Policy (CSP)',
      category: 'headers', status: 'fail', score: 0, weight: 12,
      description: 'CSP restricts which scripts, styles, and resources the browser may load.',
      details: 'CSP header is absent. The site has no XSS mitigation at the HTTP header level.',
      risk: 'Without CSP, injected scripts can run freely — stealing cookies, redirecting users, or performing CSRF.',
      owasp: 'A05:2021 - Security Misconfiguration',
      remediation: "Add: Content-Security-Policy: default-src 'self'\nThen whitelist additional needed origins. Use nonces or hashes instead of 'unsafe-inline'.",
      rawValue: 'absent',
    };
  }

  const issues: { penalty: number; message: string }[] = [];
  const lower = value.toLowerCase();

  if (lower.includes("'unsafe-inline'")) {
    issues.push({ penalty: 35, message: "'unsafe-inline' allows inline scripts/styles — this negates XSS protection" });
  }
  if (lower.includes("'unsafe-eval'")) {
    issues.push({ penalty: 25, message: "'unsafe-eval' allows eval() and dynamic code execution" });
  }
  if (/script-src[^;]*\s\*/.test(lower) || (/default-src[^;]*\s\*/.test(lower) && !lower.includes('script-src'))) {
    issues.push({ penalty: 40, message: 'Wildcard (*) in script-src allows scripts from any origin' });
  }
  if (!lower.includes('default-src') && !lower.includes('script-src')) {
    issues.push({ penalty: 20, message: 'No default-src or script-src directive — scripts are unconstrained' });
  }

  const totalPenalty = issues.reduce((sum, i) => sum + i.penalty, 0);
  const score = Math.max(0, 100 - totalPenalty);
  const status = score >= 80 ? 'pass' : score >= 40 ? 'warn' : 'fail';

  return {
    id: 'csp', name: 'Content-Security-Policy (CSP)',
    category: 'headers', status, score, weight: 12,
    description: 'CSP restricts which scripts, styles, and resources the browser may load.',
    details: issues.length === 0
      ? 'CSP is present with no critical unsafe directives detected.'
      : `CSP weaknesses found:\n${issues.map(i => '• ' + i.message).join('\n')}`,
    risk: score < 50 ? 'Weak CSP provides minimal XSS protection.' : issues.length > 0 ? 'CSP has directives that weaken XSS protection.' : 'CSP is well-configured.',
    owasp: 'A05:2021 - Security Misconfiguration',
    remediation: issues.length > 0
      ? "Remove 'unsafe-inline' and 'unsafe-eval' (replace with nonces or hashes). Remove wildcards. Use HTTPS scheme only."
      : 'No action needed.',
    rawValue: value.length > 200 ? value.substring(0, 200) + '…' : value,
  };
}

function simpleCheck(
  id: string, name: string, value: string | undefined,
  goodValues: string[], weight: number,
  description: string, risk: string, remediation: string, owasp?: string
): ScanResult {
  if (!value) {
    return {
      id, name, category: 'headers', status: 'fail', score: 0, weight,
      description, details: `${name} header is absent.`,
      risk, owasp, remediation, rawValue: 'absent',
    };
  }
  const lower = value.toLowerCase();
  const isGood = goodValues.some(g => lower.includes(g.toLowerCase()));
  return {
    id, name, category: 'headers',
    status: isGood ? 'pass' : 'warn',
    score: isGood ? 100 : 50,
    weight, description,
    details: isGood
      ? `${name}: ${value}`
      : `${name} value "${value}" is not one of the recommended values: ${goodValues.join(', ')}`,
    risk, owasp, remediation, rawValue: value,
  };
}

export function runHeadersCheck(ctx: ScanContext): ScanResult[] {
  const h = ctx.responseHeaders;
  const results: ScanResult[] = [];

  results.push(checkHSTS(header(h, 'strict-transport-security')));
  results.push(checkCSP(header(h, 'content-security-policy')));

  results.push(simpleCheck(
    'x-frame-options', 'X-Frame-Options',
    header(h, 'x-frame-options'),
    ['DENY', 'SAMEORIGIN'], 5,
    'Prevents the page from being embedded in iframes on other origins (clickjacking protection).',
    'Without this header, the page can be embedded in a malicious iframe to trick users into clicking hidden elements (clickjacking).',
    "Add: X-Frame-Options: DENY\nOr prefer CSP: Content-Security-Policy: frame-ancestors 'none'",
    'A05:2021 - Security Misconfiguration',
  ));

  results.push(simpleCheck(
    'x-content-type-options', 'X-Content-Type-Options',
    header(h, 'x-content-type-options'),
    ['nosniff'], 5,
    'Prevents browsers from MIME-sniffing the response content type.',
    'Without nosniff, browsers may execute files served with incorrect MIME types (e.g., a text file containing JavaScript).',
    'Add: X-Content-Type-Options: nosniff',
    'A05:2021 - Security Misconfiguration',
  ));

  results.push(simpleCheck(
    'referrer-policy', 'Referrer-Policy',
    header(h, 'referrer-policy'),
    ['no-referrer', 'strict-origin', 'strict-origin-when-cross-origin', 'same-origin'], 4,
    'Controls how much referrer information is sent with requests, preventing URL leakage to third parties.',
    'Without Referrer-Policy, internal URLs, session tokens in query strings, and user data may leak to third-party analytics or ad networks via the Referer header.',
    'Add: Referrer-Policy: strict-origin-when-cross-origin',
    'A01:2021 - Broken Access Control',
  ));

  const ppValue = header(h, 'permissions-policy');
  results.push({
    id: 'permissions-policy', name: 'Permissions-Policy',
    category: 'headers',
    status: ppValue ? 'pass' : 'warn',
    score: ppValue ? 80 : 30,
    weight: 4,
    description: 'Restricts browser features (camera, microphone, geolocation, etc.) the page may access.',
    details: ppValue
      ? `Permissions-Policy is configured: ${ppValue.substring(0, 150)}${ppValue.length > 150 ? '…' : ''}`
      : 'Permissions-Policy is absent. All browser APIs are unrestricted.',
    risk: 'Without Permissions-Policy, malicious scripts or injected content can access sensitive browser APIs without restriction.',
    owasp: 'A05:2021 - Security Misconfiguration',
    remediation: 'Add: Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()\nOnly allow features your site actually uses.',
    rawValue: ppValue ?? 'absent',
  });

  results.push(simpleCheck(
    'coop', 'Cross-Origin-Opener-Policy (COOP)',
    header(h, 'cross-origin-opener-policy'),
    ['same-origin', 'same-origin-allow-popups'], 5,
    "Isolates the page's browsing context from cross-origin documents, protecting against Spectre-like timing attacks.",
    'Without COOP, cross-origin windows can hold references to your window object, enabling timing side-channel attacks.',
    "Add: Cross-Origin-Opener-Policy: same-origin",
    'A05:2021 - Security Misconfiguration',
  ));

  return results;
}
