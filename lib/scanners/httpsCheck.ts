import type { ScanResult, ScanContext } from '@/types/scan';

export function runHttpsCheck(ctx: ScanContext): ScanResult[] {
  const results: ScanResult[] = [];

  const isHttps = ctx.isHttps;
  results.push({
    id: 'https-scheme',
    name: 'HTTPS Protocol',
    category: 'transport',
    status: isHttps ? 'pass' : 'fail',
    score: isHttps ? 100 : 0,
    weight: 15,
    description: 'The site should be served over HTTPS to encrypt data in transit.',
    details: isHttps
      ? `Site is served over HTTPS at ${ctx.finalUrl}`
      : `Site is served over plain HTTP. All data is transmitted unencrypted.`,
    risk: isHttps
      ? 'Traffic is encrypted between the browser and server.'
      : 'All data including cookies, credentials, and page content can be intercepted by network attackers (MITM).',
    owasp: 'A02:2021 - Cryptographic Failures',
    remediation: isHttps
      ? 'No action needed.'
      : "Obtain a TLS certificate (free via Let's Encrypt) and redirect all HTTP traffic to HTTPS. Configure your server to listen on port 443.",
    rawValue: ctx.finalUrl,
  });

  const chain = ctx.redirectChain;
  const originalIsHttp = ctx.originalUrl.startsWith('http://');
  const startsHttp = chain.length > 0 && chain[0].protocol === 'http:';
  const endsHttps = chain.length > 0 && chain[chain.length - 1].protocol === 'https:';
  const hasHttpsRedirect = startsHttp && endsHttps;

  let redirectScore: number;
  let redirectStatus: ScanResult['status'];
  let redirectDetails: string;

  if (!originalIsHttp) {
    redirectScore = 70;
    redirectStatus = 'warn';
    redirectDetails =
      'Could not verify HTTP→HTTPS redirect because a HTTPS URL was provided. Try scanning with http:// to verify redirect behavior.';
  } else if (hasHttpsRedirect) {
    const httpHops = chain.filter(h => h.protocol === 'http:').length;
    redirectScore = httpHops === 1 ? 100 : 80;
    redirectStatus = 'pass';
    redirectDetails = `HTTP correctly redirects to HTTPS (${chain[0].statusCode} after ${httpHops} HTTP hop${httpHops > 1 ? 's' : ''}).`;
  } else {
    redirectScore = 0;
    redirectStatus = 'fail';
    redirectDetails = chain.length === 0
      ? 'HTTP requests are not redirected to HTTPS.'
      : `HTTP does not redirect to HTTPS. Chain: ${chain.map(h => `${h.statusCode} ${h.url}`).join(' → ')}`;
  }

  results.push({
    id: 'http-to-https-redirect',
    name: 'HTTP to HTTPS Redirect',
    category: 'transport',
    status: redirectStatus,
    score: redirectScore,
    weight: 8,
    description: 'HTTP requests should automatically redirect to HTTPS.',
    details: redirectDetails,
    risk: 'Users who navigate via http:// have their first request sent unencrypted, exposing them to SSL stripping attacks.',
    owasp: 'A02:2021 - Cryptographic Failures',
    remediation:
      'Configure your web server to issue a 301 redirect from http:// to https://.\nnginx: return 301 https://$host$request_uri;\nApache: Redirect permanent / https://example.com/',
  });

  return results;
}
