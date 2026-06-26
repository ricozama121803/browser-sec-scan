import type { ScanResult, ScanContext } from '@/types/scan';

const WEAK_CIPHER_PATTERNS = ['RC4', 'DES', '3DES', 'EXPORT', 'NULL', 'ANON', 'ADH-', 'EXP-'];

const TLS_SCORES: Record<string, number> = {
  TLSv1_3: 100,
  'TLSv1.3': 100,
  TLSv1_2: 70,
  'TLSv1.2': 70,
  TLSv1_1: 10,
  'TLSv1.1': 10,
  TLSv1: 0,
  'TLSv1.0': 0,
  SSLv3: 0,
  SSLv2: 0,
};

function cipherScore(name: string): { score: number; issue: string | null } {
  const upper = name.toUpperCase();
  for (const weak of WEAK_CIPHER_PATTERNS) {
    if (upper.includes(weak)) {
      return { score: 0, issue: `Weak cipher: ${name}` };
    }
  }
  if (upper.startsWith('TLS_')) return { score: 100, issue: null };
  if (upper.includes('ECDHE') && (upper.includes('GCM') || upper.includes('CHACHA20'))) {
    return { score: 100, issue: null };
  }
  if (upper.includes('DHE') && (upper.includes('GCM') || upper.includes('CHACHA20'))) {
    return { score: 90, issue: null };
  }
  if (upper.includes('ECDHE') || upper.includes('DHE')) {
    return { score: 75, issue: 'Cipher lacks AEAD — no authenticated encryption' };
  }
  return { score: 40, issue: 'No forward secrecy — past sessions can be decrypted if the private key is compromised' };
}

const failResult = (id: string, name: string): ScanResult => ({
  id,
  name,
  category: 'transport',
  status: 'fail',
  score: 0,
  weight: id === 'tls-version' ? 10 : 7,
  description: 'Cannot assess — site is not using HTTPS.',
  details: 'HTTPS must be enabled before TLS configuration can be evaluated.',
  risk: 'All traffic is transmitted unencrypted.',
  owasp: 'A02:2021 - Cryptographic Failures',
  remediation: 'Enable HTTPS first.',
});

export function runTlsCheck(ctx: ScanContext): ScanResult[] {
  if (!ctx.isHttps || !ctx.tlsInfo) {
    return [failResult('tls-version', 'TLS Version'), failResult('tls-cipher', 'TLS Cipher Suite')];
  }

  const { protocol, cipherName, cipherStandardName } = ctx.tlsInfo;
  const tlsScore = TLS_SCORES[protocol] ?? 0;
  const tlsStatus = tlsScore >= 100 ? 'pass' : tlsScore >= 70 ? 'warn' : 'fail';

  const versionResult: ScanResult = {
    id: 'tls-version',
    name: 'TLS Version',
    category: 'transport',
    status: tlsStatus,
    score: tlsScore,
    weight: 10,
    description: 'TLS 1.3 is the current standard. TLS 1.2 is acceptable. TLS 1.1 and below are deprecated.',
    details:
      tlsScore === 100
        ? 'TLS 1.3 is in use — the most secure and performant TLS version.'
        : tlsScore >= 70
        ? `TLS 1.2 is in use. Enabling TLS 1.3 improves security and performance. Disable TLS 1.1 and below.`
        : `${protocol} is in use. This version has known vulnerabilities (BEAST, POODLE, FREAK) and is deprecated by all major browsers.`,
    risk:
      tlsScore < 70
        ? `${protocol} has serious known vulnerabilities and is not safe for use.`
        : tlsScore < 100
        ? 'TLS 1.2 is secure when properly configured but lacks the improved handshake of TLS 1.3.'
        : 'No known protocol-level vulnerabilities.',
    owasp: 'A02:2021 - Cryptographic Failures',
    remediation:
      tlsScore < 100
        ? 'Configure your server for TLS 1.3 (with TLS 1.2 as fallback). Disable TLS 1.1, TLS 1.0, SSL 3.0, and SSL 2.0.\nnginx: ssl_protocols TLSv1.2 TLSv1.3;'
        : 'No action needed.',
    rawValue: protocol,
  };

  const { score: cs, issue } = cipherScore(cipherName);
  const cipherStatus = cs >= 90 ? 'pass' : cs >= 60 ? 'warn' : 'fail';
  const displayName = cipherStandardName || cipherName;

  const cipherResult: ScanResult = {
    id: 'tls-cipher',
    name: 'TLS Cipher Suite',
    category: 'transport',
    status: cipherStatus,
    score: cs,
    weight: 7,
    description: 'The cipher suite determines the encryption algorithms used for the TLS session.',
    details: issue ?? `Cipher suite ${displayName} provides strong AEAD encryption with forward secrecy.`,
    risk:
      cs < 50
        ? 'Weak ciphers can be broken by attackers, allowing decryption of all traffic.'
        : cs < 75
        ? 'No forward secrecy — if the private key is ever compromised, all recorded past sessions can be decrypted.'
        : 'Strong cipher providing authenticated encryption with forward secrecy.',
    owasp: 'A02:2021 - Cryptographic Failures',
    remediation:
      cs < 100
        ? 'Prefer ECDHE+AES-256-GCM or ChaCha20-Poly1305 cipher suites.\nnginx: ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384;'
        : 'No action needed.',
    rawValue: displayName,
  };

  return [versionResult, cipherResult];
}
