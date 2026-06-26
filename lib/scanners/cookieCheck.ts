import type { ScanResult, ScanContext } from '@/types/scan';

interface ParsedCookie {
  raw: string;
  name: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: 'strict' | 'lax' | 'none' | null;
  sameSiteNoneWithoutSecure: boolean;
}

function parseCookie(raw: string): ParsedCookie {
  const parts = raw.split(/;\s*/);
  const [nameRaw] = parts[0].split('=');
  const name = nameRaw.trim();
  const attrs = parts.slice(1).map(p => p.toLowerCase().trim());

  const sameSiteAttr = attrs.find(a => a.startsWith('samesite='));
  const sameSiteVal = sameSiteAttr ? (sameSiteAttr.split('=')[1] as 'strict' | 'lax' | 'none') : null;
  const hasSecure = attrs.some(a => a === 'secure');

  return {
    raw,
    name,
    secure: hasSecure,
    httpOnly: attrs.some(a => a === 'httponly'),
    sameSite: sameSiteVal,
    sameSiteNoneWithoutSecure: sameSiteVal === 'none' && !hasSecure,
  };
}

export function runCookieCheck(ctx: ScanContext): ScanResult[] {
  if (ctx.rawCookies.length === 0) {
    return [{
      id: 'cookie-flags',
      name: 'Cookie Security Flags',
      category: 'cookies',
      status: 'info',
      score: 100,
      weight: 5,
      description: 'No Set-Cookie headers were found in the response.',
      details: 'No cookies were set at this URL. If the site uses sessions, cookies are likely set at the login endpoint.',
      risk: 'N/A — no cookies detected at this endpoint.',
      remediation: 'No action needed for this URL. Ensure any authentication endpoints set cookies with Secure, HttpOnly, and SameSite attributes.',
    }];
  }

  const cookies = ctx.rawCookies.map(parseCookie);
  const results: ScanResult[] = [];
  const total = cookies.length;

  // Secure flag
  const insecure = cookies.filter(c => !c.secure);
  results.push({
    id: 'cookie-secure',
    name: 'Cookie Secure Flag',
    category: 'cookies',
    status: insecure.length === 0 ? 'pass' : 'fail',
    score: insecure.length === 0 ? 100 : Math.round(((total - insecure.length) / total) * 100),
    weight: 8,
    description: 'The Secure flag prevents cookies from being sent over unencrypted HTTP connections.',
    details: insecure.length === 0
      ? `All ${total} cookie${total > 1 ? 's have' : ' has'} the Secure flag.`
      : `${insecure.length} of ${total} cookies lack the Secure flag: ${insecure.map(c => c.name).join(', ')}`,
    risk: insecure.length > 0
      ? 'Cookies without Secure can be transmitted over HTTP and intercepted by network attackers.'
      : 'All cookies are Secure-only.',
    owasp: 'A02:2021 - Cryptographic Failures',
    remediation: 'Add the Secure attribute to all Set-Cookie headers:\nSet-Cookie: session=value; Secure; HttpOnly; SameSite=Strict',
    rawValue: insecure.length === 0 ? 'all secure' : insecure.map(c => c.name).join(', '),
  });

  // HttpOnly flag
  const nonHttpOnly = cookies.filter(c => !c.httpOnly);
  results.push({
    id: 'cookie-httponly',
    name: 'Cookie HttpOnly Flag',
    category: 'cookies',
    status: nonHttpOnly.length === 0 ? 'pass' : 'warn',
    score: nonHttpOnly.length === 0 ? 100 : Math.round(((total - nonHttpOnly.length) / total) * 100),
    weight: 6,
    description: 'HttpOnly prevents JavaScript from reading cookies, protecting against XSS-based cookie theft.',
    details: nonHttpOnly.length === 0
      ? `All ${total} cookie${total > 1 ? 's have' : ' has'} the HttpOnly flag.`
      : `${nonHttpOnly.length} cookie${nonHttpOnly.length > 1 ? 's lack' : ' lacks'} HttpOnly: ${nonHttpOnly.map(c => c.name).join(', ')}. JavaScript can read these.`,
    risk: nonHttpOnly.length > 0
      ? 'JavaScript-accessible cookies can be stolen via XSS, even with a CSP in place.'
      : 'No JavaScript access to cookies.',
    owasp: 'A07:2021 - Identification and Authentication Failures',
    remediation: 'Add HttpOnly to all session and authentication cookies.\nOnly omit HttpOnly for cookies that JavaScript legitimately needs to read (e.g., CSRF tokens).',
    rawValue: nonHttpOnly.length === 0 ? 'all httponly' : nonHttpOnly.map(c => c.name).join(', '),
  });

  // SameSite attribute
  const noSameSite = cookies.filter(c => !c.sameSite);
  const noneWithoutSecure = cookies.filter(c => c.sameSiteNoneWithoutSecure);
  const sameSiteNone = cookies.filter(c => c.sameSite === 'none' && !c.sameSiteNoneWithoutSecure);

  let sameSiteScore: number;
  let sameSiteStatus: ScanResult['status'];
  let sameSiteDetails: string;

  if (noneWithoutSecure.length > 0) {
    sameSiteScore = 0;
    sameSiteStatus = 'fail';
    sameSiteDetails = `${noneWithoutSecure.length} cookie${noneWithoutSecure.length > 1 ? 's use' : ' uses'} SameSite=None without Secure: ${noneWithoutSecure.map(c => c.name).join(', ')}. Chrome ignores SameSite=None without Secure (since Chrome 80).`;
  } else if (noSameSite.length === 0 && sameSiteNone.length === 0) {
    sameSiteScore = 100;
    sameSiteStatus = 'pass';
    sameSiteDetails = `All ${total} cookie${total > 1 ? 's have' : ' has'} SameSite=Strict or SameSite=Lax.`;
  } else if (noSameSite.length === 0) {
    sameSiteScore = 70;
    sameSiteStatus = 'warn';
    sameSiteDetails = `${sameSiteNone.length} cookie${sameSiteNone.length > 1 ? 's use' : ' uses'} SameSite=None (cross-site allowed): ${sameSiteNone.map(c => c.name).join(', ')}`;
  } else {
    sameSiteScore = Math.round(((total - noSameSite.length) / total) * 80);
    sameSiteStatus = sameSiteScore >= 60 ? 'warn' : 'fail';
    sameSiteDetails = `${noSameSite.length} cookie${noSameSite.length > 1 ? 's lack' : ' lacks'} SameSite: ${noSameSite.map(c => c.name).join(', ')}`;
  }

  results.push({
    id: 'cookie-samesite',
    name: 'Cookie SameSite Attribute',
    category: 'cookies',
    status: sameSiteStatus,
    score: sameSiteScore,
    weight: 5,
    description: 'SameSite controls when cookies are sent with cross-site requests, preventing CSRF attacks.',
    details: sameSiteDetails,
    risk: noSameSite.length > 0 || noneWithoutSecure.length > 0
      ? 'Cookies without SameSite (or with SameSite=None) are sent with cross-site requests, enabling CSRF attacks.'
      : sameSiteNone.length > 0
      ? 'SameSite=None cookies are intentionally cross-site — ensure this is required.'
      : 'CSRF protection via SameSite is in place.',
    owasp: 'A01:2021 - Broken Access Control',
    remediation: 'Add SameSite=Strict or SameSite=Lax to all cookies.\nUse SameSite=None; Secure only for cookies that must be sent in cross-site contexts (e.g., embedded widgets).',
  });

  return results;
}
