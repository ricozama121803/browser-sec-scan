export type ScanStatus = 'pass' | 'warn' | 'fail' | 'info';

export type ScanCategory = 'transport' | 'headers' | 'cookies' | 'cors' | 'source' | 'dns' | 'disclosure';

export interface ScanResult {
  id: string;
  name: string;
  category: ScanCategory;
  status: ScanStatus;
  score: number;
  weight: number;
  description: string;
  details: string;
  risk: string;
  owasp?: string;
  remediation: string;
  rawValue?: string;
}

export interface RedirectHop {
  url: string;
  statusCode: number;
  protocol: 'http:' | 'https:';
}

export interface TLSInfo {
  protocol: string;
  cipherName: string;
  cipherStandardName: string;
  isAuthorized: boolean;
  authorizationError: string | null;
}

export interface CertInfo {
  subject: Record<string, string>;
  issuer: Record<string, string>;
  validFrom: string;
  validTo: string;
  daysUntilExpiry: number;
  subjectAltNames: string[];
  fingerprint256: string;
  isExpired: boolean;
  isSelfSigned: boolean;
}

export interface ScanContext {
  originalUrl: string;
  finalUrl: string;
  hostname: string;
  isHttps: boolean;
  responseHeaders: Record<string, string | string[]>;
  statusCode: number;
  redirectChain: RedirectHop[];
  tlsInfo: TLSInfo | null;
  certInfo: CertInfo | null;
  rawCookies: string[];
  rawHtml?: string;
}

export interface ScanReport {
  url: string;
  scannedAt: string;
  overallScore: number;
  results: ScanResult[];
  redirectChain: RedirectHop[];
  tlsInfo: TLSInfo | null;
  certInfo: CertInfo | null;
  error?: string;
}
