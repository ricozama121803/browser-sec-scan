import type { ScanResult, ScanContext } from '@/types/scan';

const noHttps = (): ScanResult => ({
  id: 'cert-validity',
  name: 'Certificate Validity',
  category: 'transport',
  status: 'fail',
  score: 0,
  weight: 8,
  description: 'TLS certificate cannot be assessed — site is not using HTTPS.',
  details: 'HTTPS is required to evaluate certificate validity.',
  risk: 'No encryption in use.',
  owasp: 'A02:2021 - Cryptographic Failures',
  remediation: 'Enable HTTPS first.',
});

export function runCertCheck(ctx: ScanContext): ScanResult[] {
  if (!ctx.isHttps || !ctx.certInfo) return [noHttps()];

  const { isExpired, isSelfSigned, daysUntilExpiry, subject, issuer, subjectAltNames, fingerprint256 } = ctx.certInfo;
  const isAuthorized = ctx.tlsInfo?.isAuthorized ?? false;
  const authError = ctx.tlsInfo?.authorizationError;

  let validityScore: number;
  let validityStatus: ScanResult['status'];
  let validityDetails: string;

  if (isExpired) {
    validityScore = 0;
    validityStatus = 'fail';
    validityDetails = `Certificate expired ${Math.abs(daysUntilExpiry)} days ago. Browsers show security warnings.`;
  } else if (isSelfSigned) {
    validityScore = 20;
    validityStatus = 'fail';
    validityDetails = `Certificate is self-signed (issuer: ${issuer.CN || issuer.O || 'unknown'}). Browsers show an untrusted certificate warning.`;
  } else if (!isAuthorized) {
    validityScore = 10;
    validityStatus = 'fail';
    validityDetails = `Certificate validation failed: ${authError}. Browsers will show a security error.`;
  } else {
    validityScore = 100;
    validityStatus = 'pass';
    const san = subjectAltNames.slice(0, 4).join(', ') + (subjectAltNames.length > 4 ? ` +${subjectAltNames.length - 4} more` : '');
    validityDetails = `Valid certificate issued by ${issuer.O || issuer.CN}. SANs: ${san || subject.CN || 'none'}.`;
  }

  const validityResult: ScanResult = {
    id: 'cert-validity',
    name: 'Certificate Validity',
    category: 'transport',
    status: validityStatus,
    score: validityScore,
    weight: 8,
    description: 'The TLS certificate must be valid, unexpired, and issued by a trusted Certificate Authority.',
    details: validityDetails,
    risk:
      validityScore < 50
        ? 'An invalid certificate means the server identity cannot be verified. Attackers can substitute their own certificate in MITM attacks.'
        : 'Certificate chain is trusted by major browsers.',
    owasp: 'A02:2021 - Cryptographic Failures',
    remediation:
      validityScore < 100
        ? "Use a certificate from a trusted CA. Let's Encrypt provides free certificates.\ncertbot --nginx -d yourdomain.com"
        : 'No action needed.',
    rawValue: fingerprint256 ? `SHA256: ${fingerprint256}` : (subject.CN || 'unknown'),
  };

  let expiryScore: number;
  let expiryStatus: ScanResult['status'];
  let expiryDetails: string;

  if (daysUntilExpiry <= 0) {
    expiryScore = 0;
    expiryStatus = 'fail';
    expiryDetails = 'Certificate has expired.';
  } else if (daysUntilExpiry <= 14) {
    expiryScore = 10;
    expiryStatus = 'fail';
    expiryDetails = `Certificate expires in ${daysUntilExpiry} days — CRITICAL. Renew immediately.`;
  } else if (daysUntilExpiry <= 30) {
    expiryScore = 40;
    expiryStatus = 'warn';
    expiryDetails = `Certificate expires in ${daysUntilExpiry} days. Renewal needed soon.`;
  } else if (daysUntilExpiry <= 60) {
    expiryScore = 70;
    expiryStatus = 'warn';
    expiryDetails = `Certificate expires in ${daysUntilExpiry} days. Plan your renewal.`;
  } else {
    expiryScore = 100;
    expiryStatus = 'pass';
    expiryDetails = `Certificate is valid for ${daysUntilExpiry} more days (expires ${ctx.certInfo.validTo}).`;
  }

  const expiryResult: ScanResult = {
    id: 'cert-expiry',
    name: 'Certificate Expiry',
    category: 'transport',
    status: expiryStatus,
    score: expiryScore,
    weight: 7,
    description: 'Certificates should be renewed well before expiry to prevent outages.',
    details: expiryDetails,
    risk:
      daysUntilExpiry <= 30
        ? 'Expired certificates cause browser security warnings and complete site inaccessibility. Automated renewal is essential.'
        : 'Certificate is not near expiry.',
    owasp: 'A02:2021 - Cryptographic Failures',
    remediation:
      daysUntilExpiry <= 60
        ? "Set up automated certificate renewal. With certbot: add a cron job for 'certbot renew'. Certificates should be renewed when <30 days remain."
        : 'No action needed.',
    rawValue: `Expires: ${ctx.certInfo.validTo} (${daysUntilExpiry} days remaining)`,
  };

  return [validityResult, expiryResult];
}
