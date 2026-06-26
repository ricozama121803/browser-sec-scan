import type { ScanResult, ScanContext } from '@/types/scan';

export function runCorsCheck(ctx: ScanContext): ScanResult[] {
  const h = ctx.responseHeaders;
  const origin = (Array.isArray(h['access-control-allow-origin'])
    ? h['access-control-allow-origin'][0]
    : h['access-control-allow-origin'] as string | undefined)?.trim();
  const credentials = Array.isArray(h['access-control-allow-credentials'])
    ? h['access-control-allow-credentials'][0]
    : h['access-control-allow-credentials'] as string | undefined;
  const methods = Array.isArray(h['access-control-allow-methods'])
    ? h['access-control-allow-methods'][0]
    : h['access-control-allow-methods'] as string | undefined;

  if (!origin) {
    return [{
      id: 'cors-policy', name: 'CORS Policy',
      category: 'cors', status: 'pass', score: 100, weight: 8,
      description: 'CORS controls which origins can make cross-site requests to this server.',
      details: 'No Access-Control-Allow-Origin header found. Cross-origin requests are blocked by default (browser same-origin policy).',
      risk: 'No CORS exposure.',
      owasp: 'A01:2021 - Broken Access Control',
      remediation: 'No action needed. Only add CORS headers when cross-origin access is intentionally required.',
    }];
  }

  if (origin === '*' && credentials === 'true') {
    return [{
      id: 'cors-policy', name: 'CORS Policy',
      category: 'cors', status: 'fail', score: 0, weight: 8,
      description: 'Wildcard CORS with credentials is an invalid and dangerous configuration.',
      details: 'Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true is rejected by browsers, but signals broken CORS logic that may be dynamically reflecting the Origin header.',
      risk: 'If the server reflects the Origin header with credentials allowed (a common pattern), any website can make authenticated requests to this API.',
      owasp: 'A01:2021 - Broken Access Control',
      remediation: 'Never combine * with credentials. Use a specific trusted origin:\nAccess-Control-Allow-Origin: https://your-app.com',
      rawValue: `Origin: ${origin}, Credentials: ${credentials}`,
    }];
  }

  if (origin === '*') {
    return [{
      id: 'cors-policy', name: 'CORS Policy',
      category: 'cors', status: 'warn', score: 40, weight: 8,
      description: 'Wildcard CORS allows any origin to read responses from this server.',
      details: `Access-Control-Allow-Origin: * is set${methods ? ` with methods: ${methods}` : ''}. Any website can send requests and read the responses.`,
      risk: "Any malicious site can read your API responses. Without credentials this doesn't allow authenticated actions, but all public API data is exposed.",
      owasp: 'A01:2021 - Broken Access Control',
      remediation: 'Replace * with specific trusted origins. If this is a public API, ensure sensitive data is never returned without authentication.',
      rawValue: origin,
    }];
  }

  if (origin === 'null') {
    return [{
      id: 'cors-policy', name: 'CORS Policy',
      category: 'cors', status: 'fail', score: 20, weight: 8,
      description: 'CORS origin "null" is exploitable by sandboxed iframes and local files.',
      details: 'Access-Control-Allow-Origin: null allows requests from sandboxed iframes, data: URIs, and local HTML files — all of which send Origin: null.',
      risk: 'A malicious site can send a sandboxed iframe to make requests that appear to come from "null" and read your API responses.',
      owasp: 'A01:2021 - Broken Access Control',
      remediation: 'Never use "null" as an allowed origin. Use specific HTTPS origins.',
      rawValue: origin,
    }];
  }

  const isInsecureOrigin = origin.startsWith('http://') && !origin.startsWith('http://localhost');
  return [{
    id: 'cors-policy', name: 'CORS Policy',
    category: 'cors',
    status: isInsecureOrigin ? 'warn' : 'pass',
    score: isInsecureOrigin ? 60 : 100,
    weight: 8,
    description: 'CORS is restricted to specific trusted origins.',
    details: `Cross-origin access is restricted to: ${origin}${isInsecureOrigin ? ' (WARNING: this is an HTTP origin, not HTTPS)' : ''}`,
    risk: isInsecureOrigin
      ? 'Allowing an HTTP origin means your HTTPS responses can be read by code loaded over unencrypted HTTP.'
      : 'CORS is appropriately restricted to a specific origin.',
    owasp: 'A01:2021 - Broken Access Control',
    remediation: isInsecureOrigin
      ? `Change the allowed origin to HTTPS: ${origin.replace('http://', 'https://')}`
      : 'No action needed.',
    rawValue: origin,
  }];
}
