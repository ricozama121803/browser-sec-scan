import { chromium } from 'playwright';

export interface CrawlOptions {
  startUrl: string;
  maxPages?: number;
  maxDepth?: number;
  rateLimitMs?: number;
  respectRobots?: boolean;
}

export interface FormInfo {
  action: string;
  method: string;
  fields: string[];
  hasHiddenInputs: boolean;
  suspectedCsrfField: boolean;
}

export interface CrawledPage {
  url: string;
  depth: number;
  statusCode: number;
  finalUrl: string;
  headers: Record<string, string>;
  cookies: string[];
  html: string;
  forms: FormInfo[];
  links: string[];
  scripts: string[];
  timingMs: number;
}

export type CrawlEvent =
  | { type: 'start'; totalBudget: number }
  | { type: 'page'; page: CrawledPage }
  | { type: 'error'; url: string; message: string }
  | { type: 'robots'; disallowed: string[] }
  | { type: 'done'; pagesScanned: number; skipped: number };

interface QueueItem { url: string; depth: number }

function normalizeUrl(href: string, base: string): string | null {
  try {
    const u = new URL(href, base);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    u.hash = '';
    return u.href;
  } catch { return null; }
}

async function fetchRobotsTxt(origin: string): Promise<string[]> {
  try {
    const res = await fetch(`${origin}/robots.txt`, { signal: AbortSignal.timeout(4000) });
    if (!res.ok) return [];
    const text = await res.text();
    const disallowed: string[] = [];
    let inDefault = false;
    for (const line of text.split('\n')) {
      const trimmed = line.trim();
      if (/^User-agent:\s*\*/i.test(trimmed)) { inDefault = true; continue; }
      if (/^User-agent:/i.test(trimmed)) { inDefault = false; continue; }
      if (inDefault && /^Disallow:/i.test(trimmed)) {
        const path = trimmed.replace(/^Disallow:\s*/i, '').trim();
        if (path) disallowed.push(path);
      }
    }
    return disallowed;
  } catch { return []; }
}

function isDisallowed(pathname: string, rules: string[]): boolean {
  return rules.some(rule => pathname.startsWith(rule));
}

export async function* crawl(
  opts: CrawlOptions,
  signal?: AbortSignal
): AsyncGenerator<CrawlEvent> {
  const maxPages    = Math.min(opts.maxPages ?? 20, 50);
  const maxDepth    = Math.min(opts.maxDepth ?? 3, 5);
  const rateLimit   = Math.max(opts.rateLimitMs ?? 700, 500);
  const respectRobots = opts.respectRobots !== false;

  const startUrl = new URL(opts.startUrl);
  const origin   = startUrl.origin;

  const visited  = new Set<string>();
  const queue: QueueItem[] = [{ url: opts.startUrl, depth: 0 }];

  let pagesScanned = 0;
  let skipped      = 0;

  const robotsRules: string[] = [];
  if (respectRobots) {
    const rules = await fetchRobotsTxt(origin);
    robotsRules.push(...rules);
    if (rules.length > 0) yield { type: 'robots', disallowed: rules };
  }

  yield { type: 'start', totalBudget: maxPages };

  const browser = await chromium.launch({
    headless: true,
    args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage'],
  });

  try {
    const context = await browser.newContext({
      userAgent: 'BrowserSecScanner/1.0 (authorized security test; +https://github.com/browser-sec-scan)',
      ignoreHTTPSErrors: true,
    });

    while (queue.length > 0 && pagesScanned < maxPages) {
      if (signal?.aborted) break;

      const item = queue.shift()!;
      const normalized = normalizeUrl(item.url, origin) ?? item.url;

      if (visited.has(normalized)) { skipped++; continue; }
      if (new URL(normalized).origin !== origin) { skipped++; continue; }
      if (respectRobots && isDisallowed(new URL(normalized).pathname, robotsRules)) { skipped++; continue; }

      visited.add(normalized);

      // Rate limit between requests
      if (pagesScanned > 0) await new Promise(r => setTimeout(r, rateLimit));
      if (signal?.aborted) break;

      const page = await context.newPage();
      const startMs = Date.now();

      try {
        let statusCode = 0;
        let responseHeaders: Record<string, string> = {};

        const response = await page.goto(normalized, {
          waitUntil: 'domcontentloaded',
          timeout: 10_000,
        });

        if (response) {
          statusCode     = response.status();
          responseHeaders = response.headers() as Record<string, string>;
        }

        const finalUrl  = page.url();
        const timingMs  = Date.now() - startMs;
        const html      = await page.content();

        // Extract cookies as string array (name=value format)
        const cookies = (await context.cookies(finalUrl)).map(c => `${c.name}=${c.value}`);

        // Extract all same-domain links
        const hrefs = await page.$$eval('a[href]', els =>
          els.map(el => (el as HTMLAnchorElement).href).filter(Boolean)
        );
        const links: string[] = [];
        for (const href of hrefs) {
          const norm = normalizeUrl(href, finalUrl);
          if (norm && new URL(norm).origin === origin && !visited.has(norm)) {
            links.push(norm);
          }
        }

        // Extract script sources
        const scripts = await page.$$eval('script[src]', els =>
          els.map(el => (el as HTMLScriptElement).src).filter(Boolean)
        );

        // Extract forms
        const forms: FormInfo[] = await page.$$eval('form', (els) =>
          els.map(el => {
            const form = el as HTMLFormElement;
            const inputs = Array.from(form.querySelectorAll('input, select, textarea'));
            const fields = inputs.map(i => (i as HTMLInputElement).name).filter(Boolean);
            const hiddenInputs = inputs.filter(i => (i as HTMLInputElement).type === 'hidden');
            const csrfField = hiddenInputs.some(i =>
              /csrf|token|nonce|_token|authenticity|verification/i.test((i as HTMLInputElement).name)
            );
            return {
              action:             form.action || '',
              method:             (form.method || 'get').toUpperCase(),
              fields,
              hasHiddenInputs:    hiddenInputs.length > 0,
              suspectedCsrfField: csrfField,
            };
          })
        );

        const crawledPage: CrawledPage = {
          url:     normalized,
          depth:   item.depth,
          statusCode,
          finalUrl,
          headers: responseHeaders,
          cookies,
          html:    html.slice(0, 512 * 1024),
          forms,
          links,
          scripts,
          timingMs,
        };

        pagesScanned++;
        yield { type: 'page', page: crawledPage };

        // Enqueue discovered links if within depth budget
        if (item.depth < maxDepth) {
          for (const link of links) {
            if (!visited.has(link)) queue.push({ url: link, depth: item.depth + 1 });
          }
        }
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        yield { type: 'error', url: normalized, message };
      } finally {
        await page.close();
      }
    }

    await context.close();
  } finally {
    await browser.close();
  }

  yield { type: 'done', pagesScanned, skipped };
}
