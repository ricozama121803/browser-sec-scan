import https from 'https';
import http from 'http';
import type { IncomingMessage } from 'http';
import type { TLSSocket } from 'tls';
import { validateUrlForScan, isPrivateIP } from './ssrf';
import { runHttpsCheck } from './scanners/httpsCheck';
import { runTlsCheck } from './scanners/tlsCheck';
import { runCertCheck } from './scanners/certCheck';
import { runHeadersCheck } from './scanners/headersCheck';
import { runCookieCheck } from './scanners/cookieCheck';
import { runCorsCheck } from './scanners/corsCheck';
import { runRedirectCheck } from './scanners/redirectCheck';
import { runSourceCheck } from './scanners/sourceCheck';
import { runDnsCheck } from './scanners/dnsCheck';
import { runDisclosureCheck } from './scanners/disclosureCheck';
import type { ScanReport, ScanContext, RedirectHop, TLSInfo, CertInfo, ScanResult } from '@/types/scan';
import { promises as dns } from 'dns';

const TIMEOUT_MS = 10_000;
const MAX_REDIRECTS = 5;
const USER_AGENT = 'Mozilla/5.0 (compatible; BrowserSecScanner/1.0; +https://github.com/browser-sec-scan)';

function makeRequest(url: URL, timeout: number): Promise<{ res: IncomingMessage; url: URL }> {
  return new Promise((resolve, reject) => {
    const isHttps = url.protocol === 'https:';
    const mod = isHttps ? https : http;
    const port = url.port ? parseInt(url.port, 10) : (isHttps ? 443 : 80);

    const req = mod.request(
      {
        hostname: url.hostname,
        port,
        method: 'GET',
        path: (url.pathname || '/') + url.search,
        timeout,
        rejectUnauthorized: false,
        headers: {
          'User-Agent': USER_AGENT,
          'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
          'Accept-Language': 'en-US,en;q=0.5',
          'Connection': 'close',
        },
      },
      (res) => resolve({ res, url })
    );

    req.on('timeout', () => req.destroy(new Error(`Request timed out after ${timeout}ms`)));
    req.on('error', reject);
    req.end();
  });
}

async function validateRedirectTarget(location: string, base: URL): Promise<URL> {
  const next = new URL(location, base.href);
  // Re-validate each redirect target for SSRF
  try {
    const addresses = await dns.lookup(next.hostname, { all: true });
    for (const { address } of addresses) {
      if (isPrivateIP(address)) {
        throw new Error(`Redirect target "${next.hostname}" resolves to a private IP (${address})`);
      }
    }
  } catch (e: unknown) {
    const err = e as Error;
    if (err.message.includes('private IP')) throw err;
    // DNS failure on redirect target — let the connection attempt fail naturally
  }
  return next;
}

async function followRedirects(
  startUrl: URL,
  timeout: number
): Promise<{ hops: RedirectHop[]; finalRes: IncomingMessage; finalUrl: URL }> {
  const hops: RedirectHop[] = [];
  let currentUrl = startUrl;

  for (let i = 0; i <= MAX_REDIRECTS; i++) {
    const { res, url } = await makeRequest(currentUrl, timeout);

    hops.push({
      url: url.href,
      statusCode: res.statusCode ?? 0,
      protocol: url.protocol as 'http:' | 'https:',
    });

    const isRedirect = [301, 302, 303, 307, 308].includes(res.statusCode ?? 0);
    const location = Array.isArray(res.headers['location'])
      ? res.headers['location'][0]
      : res.headers['location'];

    if (isRedirect && location) {
      res.resume(); // drain to free socket
      currentUrl = await validateRedirectTarget(location, currentUrl);
      continue;
    }

    return { hops, finalRes: res, finalUrl: currentUrl };
  }

  throw new Error(`Too many redirects (max ${MAX_REDIRECTS})`);
}

function extractTLSInfo(res: IncomingMessage): TLSInfo | null {
  const sock = res.socket as TLSSocket;
  if (!sock || typeof sock.getPeerCertificate !== 'function') return null;
  try {
    return {
      protocol: sock.getProtocol?.() ?? 'unknown',
      cipherName: sock.getCipher?.()?.name ?? 'unknown',
      cipherStandardName: (sock.getCipher?.() as { standardName?: string })?.standardName ?? '',
      isAuthorized: sock.authorized ?? false,
      authorizationError: sock.authorizationError?.toString() ?? null,
    };
  } catch {
    return null;
  }
}

function extractCertInfo(res: IncomingMessage): CertInfo | null {
  const sock = res.socket as TLSSocket;
  if (!sock || typeof sock.getPeerCertificate !== 'function') return null;
  try {
    const cert = sock.getPeerCertificate(false);
    if (!cert || Object.keys(cert).length === 0) return null;

    const validTo = new Date(cert.valid_to);
    const daysUntilExpiry = Math.floor((validTo.getTime() - Date.now()) / 86_400_000);

    const sanString = (cert as { subjectaltname?: string }).subjectaltname ?? '';
    const subjectAltNames = sanString
      .split(',')
      .map((s: string) => s.trim().replace(/^DNS:/, '').replace(/^IP Address:/i, 'IP:'))
      .filter(Boolean);

    const sub = cert.subject as Record<string, string> ?? {};
    const iss = cert.issuer as Record<string, string> ?? {};
    const isSelfSigned = sub.CN === iss.CN && JSON.stringify(sub) === JSON.stringify(iss);

    return {
      subject: sub,
      issuer: iss,
      validFrom: cert.valid_from,
      validTo: cert.valid_to,
      daysUntilExpiry,
      subjectAltNames,
      fingerprint256: (cert as { fingerprint256?: string }).fingerprint256 ?? '',
      isExpired: daysUntilExpiry < 0,
      isSelfSigned,
    };
  } catch {
    return null;
  }
}

function normalizeHeaders(
  raw: Record<string, string | string[] | undefined>
): Record<string, string | string[]> {
  const out: Record<string, string | string[]> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (v !== undefined) out[k.toLowerCase()] = v;
  }
  return out;
}

export async function runScan(rawUrl: string): Promise<ScanReport> {
  const scannedAt = new Date().toISOString();

  const { url: parsedUrl } = await validateUrlForScan(rawUrl);
  const originalUrl = parsedUrl.href;

  // Start DNS checks immediately — they run in parallel with the HTTP scan
  const dnsPromise = runDnsCheck(parsedUrl.hostname).catch((): ScanResult[] => []);

  const { hops: redirectChain, finalRes, finalUrl } = await followRedirects(parsedUrl, TIMEOUT_MS);

  const isHttps = finalUrl.protocol === 'https:';
  // Extract TLS/cert SYNCHRONOUSLY here before any async ops
  const tlsInfo = isHttps ? extractTLSInfo(finalRes) : null;
  const certInfo = isHttps ? extractCertInfo(finalRes) : null;

  const headers = normalizeHeaders(finalRes.headers as Record<string, string | string[] | undefined>);
  const rawCookies: string[] = Array.isArray(headers['set-cookie'])
    ? headers['set-cookie'] as string[]
    : headers['set-cookie']
    ? [headers['set-cookie'] as string]
    : [];

  // Capture HTML body (≤512KB) for source analysis; drain and discard for non-HTML responses
  const contentType = ((headers['content-type'] as string | undefined) ?? '').toLowerCase();
  const isHtml = contentType.includes('text/html') || contentType === '';
  const BODY_LIMIT = 512 * 1024;

  const rawHtml = await new Promise<string | undefined>((resolve) => {
    if (!isHtml) { finalRes.resume(); resolve(undefined); return; }
    const chunks: Buffer[] = [];
    let total = 0;
    let truncated = false;
    finalRes.on('data', (chunk: Buffer) => {
      total += chunk.length;
      if (total <= BODY_LIMIT) {
        chunks.push(chunk);
      } else if (!truncated) {
        truncated = true;
        finalRes.destroy();
      }
    });
    const done = () => resolve(chunks.length > 0 ? Buffer.concat(chunks).toString('utf-8') : undefined);
    finalRes.on('end', done);
    finalRes.on('close', done);
    finalRes.on('error', () => done());
  });

  const ctx: ScanContext = {
    originalUrl,
    finalUrl: finalUrl.href,
    hostname: finalUrl.hostname,
    isHttps,
    responseHeaders: headers,
    statusCode: finalRes.statusCode ?? 0,
    redirectChain,
    tlsInfo,
    certInfo,
    rawCookies,
    rawHtml,
  };

  // Run disclosure probes (extra HTTP requests) in parallel with already-running DNS
  const [dnsResults, disclosureResults] = await Promise.all([
    dnsPromise,
    runDisclosureCheck(ctx).catch((): ScanResult[] => []),
  ]);

  const allResults = [
    ...runHttpsCheck(ctx),
    ...runTlsCheck(ctx),
    ...runCertCheck(ctx),
    ...runHeadersCheck(ctx),
    ...runCookieCheck(ctx),
    ...runCorsCheck(ctx),
    ...runRedirectCheck(ctx),
    ...runSourceCheck(ctx),
    ...dnsResults,
    ...disclosureResults,
  ];

  const scorable = allResults.filter(r => r.status !== 'info');
  const totalWeight = scorable.reduce((sum, r) => sum + r.weight, 0);
  const overallScore = totalWeight > 0
    ? Math.round(scorable.reduce((sum, r) => sum + r.score * r.weight, 0) / totalWeight)
    : 0;

  return { url: originalUrl, scannedAt, overallScore, results: allResults, redirectChain, tlsInfo, certInfo };
}
