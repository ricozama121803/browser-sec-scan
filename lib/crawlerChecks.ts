import type { CrawledPage } from './crawler';

export interface CrawlFinding {
  url: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  category: string;
  title: string;
  description: string;
  evidence: string;
  remediation: string;
  owasp?: string;
}

// ─── Per-page checks ──────────────────────────────────────────────────────────

const SECURITY_HEADERS = [
  'strict-transport-security',
  'content-security-policy',
  'x-frame-options',
  'x-content-type-options',
  'referrer-policy',
  'permissions-policy',
];

function checkPageHeaders(page: CrawledPage, baselineHeaders: Set<string>): CrawlFinding[] {
  const findings: CrawlFinding[] = [];
  const h = page.headers;

  for (const header of SECURITY_HEADERS) {
    if (baselineHeaders.has(header) && !h[header]) {
      findings.push({
        url: page.url,
        severity: header === 'content-security-policy' || header === 'strict-transport-security' ? 'high' : 'medium',
        category: 'Security Headers',
        title: `Missing ${header} on inner page`,
        description: `The homepage sets "${header}" but this route does not. Security headers must be consistent across all routes.`,
        evidence: `${header} is absent on ${page.url}`,
        remediation: `Configure your server/framework to apply security headers globally, not just on the root route.`,
        owasp: 'A05:2021 - Security Misconfiguration',
      });
    }
  }

  return findings;
}

function checkPageCsrf(page: CrawledPage): CrawlFinding[] {
  return page.forms
    .filter(f => f.method === 'POST' && !f.suspectedCsrfField)
    .map(f => ({
      url: page.url,
      severity: 'high' as const,
      category: 'CSRF Protection',
      title: 'POST form without suspected CSRF token',
      description: `A form on this page submits via POST but has no hidden input field with a CSRF-like name. This may be vulnerable to Cross-Site Request Forgery.`,
      evidence: `Form action="${f.action}" fields: [${f.fields.join(', ') || 'none'}]`,
      remediation: `Add a synchronizer token pattern: generate a per-session secret, embed it as a hidden field (e.g. _csrf_token), and verify it server-side on every state-changing request.`,
      owasp: 'A01:2021 - Broken Access Control',
    }));
}

function checkReflectedParams(page: CrawledPage): CrawlFinding[] {
  const findings: CrawlFinding[] = [];
  try {
    const u = new URL(page.finalUrl);
    for (const [name, value] of u.searchParams.entries()) {
      if (value.length < 4) continue;
      // Only reflect on plain alphanumeric-ish values (no injected chars — passive only)
      if (!/^[\w\s\-.,@]+$/.test(value)) continue;
      if (page.html.includes(value)) {
        findings.push({
          url: page.url,
          severity: 'medium',
          category: 'Reflected Input (XSS Risk)',
          title: `GET param ?${name}= reflected in HTML`,
          description: `The value of query parameter "${name}" appears verbatim in the page HTML. If this value is not HTML-encoded, it may be exploitable as a reflected XSS vulnerability.`,
          evidence: `?${name}=${value.substring(0, 80)} found in page source`,
          remediation: `Ensure all user-supplied values are HTML-encoded before output. Use your framework's template escaping (e.g. React JSX, Jinja2 autoescape, Rails ERB h()). Never concatenate user input directly into HTML.`,
          owasp: 'A03:2021 - Injection',
        });
      }
    }
  } catch { /* ignore URL parse failures */ }
  return findings;
}

const SENSITIVE_PATHS = [
  /\/admin(\/|$)/i,
  /\/debug(\/|$)/i,
  /\/test(\/|$)/i,
  /\/phpinfo(\.php)?$/i,
  /\/_debug(\/|$)/i,
  /\/swagger(-ui)?(\/|$)/i,
  /\/graphql(\/|$)/i,
  /\/console(\/|$)/i,
  /\/backup(\/|$)/i,
  /\/phpmyadmin(\/|$)/i,
  /\/wp-admin(\/|$)/i,
  /\/actuator(\/|$)/i,
  /\/\.well-known\/security\.txt$/i,
];

function checkExposedPages(page: CrawledPage): CrawlFinding[] {
  const path = (() => { try { return new URL(page.url).pathname; } catch { return page.url; } })();
  if (page.statusCode !== 200) return [];
  if (!SENSITIVE_PATHS.some(re => re.test(path))) return [];

  return [{
    url: page.url,
    severity: 'critical',
    category: 'Exposed Admin/Debug Page',
    title: `Sensitive route accessible: ${path}`,
    description: `A sensitive administrative or debug endpoint returned HTTP 200 without apparent authentication. Accessible endpoints like admin panels, API explorers, or debug consoles can allow unauthorized access or information disclosure.`,
    evidence: `GET ${page.url} → HTTP ${page.statusCode}`,
    remediation: `Restrict access with authentication and IP allowlisting. For debug endpoints, disable them in production entirely via environment flags.`,
    owasp: 'A01:2021 - Broken Access Control',
  }];
}

const STACK_TRACE_PATTERNS: { label: string; re: RegExp }[] = [
  { label: 'JavaScript stack trace', re: /at (?:Object|Function|Array|Promise)\.<(?:anonymous|[A-Za-z]+)> \(/ },
  { label: 'Python traceback', re: /Traceback \(most recent call last\):/i },
  { label: 'Java exception', re: /java\.\w+\.\w+Exception:/i },
  { label: 'PHP fatal error', re: /Fatal error:.*on line \d+/i },
  { label: 'PHP warning', re: /Warning:.*on line \d+/i },
  { label: 'SQL syntax error', re: /You have an error in your SQL syntax/i },
  { label: 'PostgreSQL error', re: /pg_exec\(\)|ERROR:.*at character \d+/i },
  { label: 'ORA error', re: /ORA-\d{5}:/i },
  { label: 'Django debug page', re: /Request Method:[\s\S]*?Django Version:/i },
  { label: 'Rails debug page', re: /RuntimeError \(|ActionController::RoutingError/i },
];

function checkErrorContent(page: CrawledPage): CrawlFinding[] {
  const findings: CrawlFinding[] = [];
  // Only check error-like pages or short responses that might be error pages
  if (page.statusCode < 400 && page.html.length > 50_000) return [];

  for (const { label, re } of STACK_TRACE_PATTERNS) {
    if (re.test(page.html)) {
      findings.push({
        url: page.url,
        severity: 'high',
        category: 'Error Disclosure',
        title: `${label} detected in response`,
        description: `The server returned a response containing a stack trace or detailed error message. This reveals internal implementation details that help attackers understand the technology stack and application logic.`,
        evidence: `Pattern matched: ${label} on ${page.url} (HTTP ${page.statusCode})`,
        remediation: `Configure production error pages to show only a generic error message. Disable debug mode (DEBUG=False in Django, Rails.env.production, NODE_ENV=production). Log full errors server-side only.`,
        owasp: 'A05:2021 - Security Misconfiguration',
      });
      break; // One finding per page is enough
    }
  }
  return findings;
}

function checkMixedContentDeep(page: CrawledPage): CrawlFinding[] {
  if (!page.finalUrl.startsWith('https://')) return [];
  const httpRe = /src=["']http:\/\//gi;
  const matches = [...page.html.matchAll(httpRe)];
  if (matches.length === 0) return [];

  return [{
    url: page.url,
    severity: 'medium',
    category: 'Mixed Content',
    title: 'HTTP resources loaded on HTTPS page',
    description: `${matches.length} resource(s) are loaded via HTTP on this HTTPS page. Modern browsers block active mixed content and warn on passive mixed content.`,
    evidence: `${matches.length} http:// src attribute(s) found on ${page.url}`,
    remediation: `Update all resource URLs to use https:// or protocol-relative // URLs. Enable Content-Security-Policy with upgrade-insecure-requests directive.`,
    owasp: 'A02:2021 - Cryptographic Failures',
  }];
}

function checkInsecureCookiesDeep(page: CrawledPage): CrawlFinding[] {
  if (page.statusCode !== 200) return [];
  if (!page.headers['set-cookie']) return [];
  const cookieHeader = page.headers['set-cookie'];
  const cookieStr = Array.isArray(cookieHeader) ? cookieHeader.join('; ') : cookieHeader;

  const insecure: string[] = [];
  for (const part of cookieStr.split(',')) {
    const nameMatch = part.match(/^\s*([^=]+)=/);
    const name = nameMatch?.[1]?.trim() ?? 'unnamed';
    if (!/;\s*secure\b/i.test(part)) insecure.push(`${name} (missing Secure)`);
    else if (!/;\s*httponly\b/i.test(part)) insecure.push(`${name} (missing HttpOnly)`);
  }

  if (insecure.length === 0) return [];

  return [{
    url: page.url,
    severity: 'medium',
    category: 'Cookie Security',
    title: `Insecure cookie flags on route-specific cookies`,
    description: `Cookies set by this specific route are missing Secure or HttpOnly flags.`,
    evidence: insecure.slice(0, 3).join(', '),
    remediation: `Set Secure and HttpOnly flags on all session cookies. Add SameSite=Lax or SameSite=Strict.`,
    owasp: 'A02:2021 - Cryptographic Failures',
  }];
}

function checkWeakCorsDeep(page: CrawledPage): CrawlFinding[] {
  const acao = page.headers['access-control-allow-origin'];
  if (!acao || acao !== '*') return [];

  // Only flag if this looks like an API route
  const path = (() => { try { return new URL(page.url).pathname; } catch { return ''; } })();
  if (!/\/(api|v\d|graphql|rest|json)/i.test(path)) return [];

  return [{
    url: page.url,
    severity: 'high',
    category: 'CORS Configuration',
    title: 'Wildcard CORS on API route',
    description: `This API route returns Access-Control-Allow-Origin: * which allows any website to make cross-origin requests and read the response.`,
    evidence: `Access-Control-Allow-Origin: * on ${page.url}`,
    remediation: `Restrict CORS to specific trusted origins. Use an allowlist rather than wildcard: Access-Control-Allow-Origin: https://app.yourdomain.com`,
    owasp: 'A01:2021 - Broken Access Control',
  }];
}

// ─── Aggregate checks ─────────────────────────────────────────────────────────

function checkInconsistentHeaders(pages: CrawledPage[]): CrawlFinding[] {
  const findings: CrawlFinding[] = [];

  for (const header of SECURITY_HEADERS) {
    const withHeader    = pages.filter(p => !!p.headers[header]).length;
    const withoutHeader = pages.filter(p => !p.headers[header]).length;

    if (withHeader > 0 && withoutHeader > 0 && pages.length >= 3) {
      findings.push({
        url: '(multiple pages)',
        severity: 'medium',
        category: 'Security Headers',
        title: `Inconsistent "${header}" across routes`,
        description: `${withHeader} page(s) set "${header}" but ${withoutHeader} page(s) do not. Security headers must be applied uniformly.`,
        evidence: `${withHeader}/${pages.length} pages have this header`,
        remediation: `Apply security headers at the global middleware layer, not per-route. In Next.js, configure headers in next.config.js; in Express, use helmet() at the app level.`,
        owasp: 'A05:2021 - Security Misconfiguration',
      });
    }
  }

  return findings;
}

function checkExternalFormActions(pages: CrawledPage[], startOrigin: string): CrawlFinding[] {
  const findings: CrawlFinding[] = [];

  for (const page of pages) {
    const external = page.forms.filter(f => {
      if (!f.action) return false;
      try { return new URL(f.action).origin !== startOrigin; }
      catch { return false; }
    });
    if (external.length > 0) {
      findings.push({
        url: page.url,
        severity: 'high',
        category: 'External Form Actions',
        title: 'Form submits to external domain',
        description: `${external.length} form(s) on this page have action URLs pointing to external domains, sending user data off-site.`,
        evidence: external.map(f => `action="${f.action}"`).slice(0, 3).join(', '),
        remediation: `Audit each external form action. If unexpected, this may indicate a supply chain compromise or injected content. Use CSP form-action directive to allowlist permitted form targets.`,
        owasp: 'A03:2021 - Injection',
      });
    }
  }

  return findings;
}

// ─── Orchestrator ─────────────────────────────────────────────────────────────

export function runCrawlerChecks(pages: CrawledPage[], startUrl: string): CrawlFinding[] {
  if (pages.length === 0) return [];

  const startOrigin = (() => { try { return new URL(startUrl).origin; } catch { return ''; } })();

  // Determine baseline security headers from first successful page
  const baseline = pages.find(p => p.statusCode === 200);
  const baselineHeaders = new Set(
    baseline ? SECURITY_HEADERS.filter(h => !!baseline.headers[h]) : []
  );

  const findings: CrawlFinding[] = [];

  for (const page of pages) {
    findings.push(
      ...checkPageHeaders(page, baselineHeaders),
      ...checkPageCsrf(page),
      ...checkReflectedParams(page),
      ...checkExposedPages(page),
      ...checkErrorContent(page),
      ...checkMixedContentDeep(page),
      ...checkInsecureCookiesDeep(page),
      ...checkWeakCorsDeep(page),
    );
  }

  // Aggregate checks
  findings.push(
    ...checkInconsistentHeaders(pages),
    ...checkExternalFormActions(pages, startOrigin),
  );

  // Sort by severity
  const order: Record<CrawlFinding['severity'], number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  findings.sort((a, b) => order[a.severity] - order[b.severity]);

  return findings;
}
