import type { ScanResult, ScanContext } from '@/types/scan';

export function runRedirectCheck(ctx: ScanContext): ScanResult[] {
  const chain = ctx.redirectChain;

  if (chain.length <= 1) {
    return [{
      id: 'redirect-chain', name: 'Redirect Chain',
      category: 'transport', status: 'info', score: 100, weight: 7,
      description: 'The redirect chain should not downgrade from HTTPS to HTTP.',
      details: 'No redirects were followed.',
      risk: 'N/A',
      owasp: 'A02:2021 - Cryptographic Failures',
      remediation: 'No action needed.',
    }];
  }

  const downgrades: string[] = [];
  for (let i = 1; i < chain.length; i++) {
    if (chain[i - 1].protocol === 'https:' && chain[i].protocol === 'http:') {
      downgrades.push(`${chain[i - 1].url} → ${chain[i].url}`);
    }
  }

  const chainDesc = chain.map((h, i) => `${i + 1}. ${h.statusCode} ${h.url}`).join('\n');

  if (downgrades.length > 0) {
    return [{
      id: 'redirect-chain', name: 'Redirect Chain',
      category: 'transport', status: 'fail', score: 0, weight: 7,
      description: 'A protocol downgrade from HTTPS to HTTP was detected in the redirect chain.',
      details: `Redirect chain contains HTTPS→HTTP downgrade:\n${downgrades.join('\n')}\n\nFull chain:\n${chainDesc}`,
      risk: 'Redirecting from HTTPS to HTTP exposes the destination URL and all subsequent traffic to network attackers.',
      owasp: 'A02:2021 - Cryptographic Failures',
      remediation: 'Ensure all redirects maintain the HTTPS scheme. Audit your redirect rules to eliminate HTTP downgrade.',
      rawValue: chain.map(h => h.url).join(' → '),
    }];
  }

  const tooLong = chain.length > 4;
  return [{
    id: 'redirect-chain', name: 'Redirect Chain',
    category: 'transport',
    status: tooLong ? 'warn' : 'pass',
    score: tooLong ? 60 : 100,
    weight: 7,
    description: 'The redirect chain should not downgrade from HTTPS to HTTP.',
    details: tooLong
      ? `Redirect chain has ${chain.length} hops (recommended: ≤4). Each hop adds latency.\n${chainDesc}`
      : `Redirect chain is clean (${chain.length} hop${chain.length > 1 ? 's' : ''}).\n${chainDesc}`,
    risk: tooLong ? 'Long redirect chains add latency and increase the attack surface.' : 'No protocol downgrades.',
    owasp: 'A02:2021 - Cryptographic Failures',
    remediation: tooLong ? 'Consolidate redirects. Each redirect hop adds ~50–200ms of latency.' : 'No action needed.',
    rawValue: chain.map(h => h.url).join(' → '),
  }];
}
