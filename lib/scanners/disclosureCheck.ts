import { probeUrl } from '@/lib/httpProbe';
import type { ScanResult, ScanContext } from '@/types/scan';

export async function runDisclosureCheck(ctx: ScanContext): Promise<ScanResult[]> {
  const headers = ctx.responseHeaders;
  const syncResults = [
    checkServerDisclosure(headers),
    checkTechDisclosure(headers),
  ];

  const baseUrl = new URL(ctx.finalUrl);
  const [traceRes, gitRes, envRes, secTxtRes] = await Promise.all([
    probeUrl(baseUrl, 'TRACE'),
    probeUrl(new URL('/.git/HEAD', ctx.finalUrl)),
    probeUrl(new URL('/.env', ctx.finalUrl)),
    probeUrl(new URL('/.well-known/security.txt', ctx.finalUrl), 'GET'),
  ]);

  return [
    ...syncResults,
    checkHttpTrace(traceRes),
    checkGitExposure(gitRes, ctx.finalUrl),
    checkEnvExposure(envRes, ctx.finalUrl),
    checkSecurityTxt(secTxtRes),
  ];
}

function getHeader(headers: ScanContext['responseHeaders'], name: string): string | undefined {
  const val = headers[name];
  return Array.isArray(val) ? val[0] : val;
}

function checkServerDisclosure(headers: ScanContext['responseHeaders']): ScanResult {
  const server = getHeader(headers, 'server');

  if (!server) {
    return {
      id: 'server-disclosure', name: 'Server Version Disclosure', category: 'disclosure',
      status: 'pass', score: 100, weight: 5,
      description: 'The Server HTTP header can reveal the web server software and version, aiding attackers in targeting known CVEs.',
      details: 'No Server header found — server software is not disclosed.',
      risk: 'No server version information is leaked.',
      owasp: 'A05:2021 - Security Misconfiguration',
      remediation: 'No action needed.',
    };
  }

  const hasVersion = /\d+\.\d+/.test(server);
  if (!hasVersion) {
    return {
      id: 'server-disclosure', name: 'Server Version Disclosure', category: 'disclosure',
      status: 'info', score: 100, weight: 5,
      description: 'The Server HTTP header can reveal the web server software and version, aiding attackers in targeting known CVEs.',
      details: `Server header present but without a version number: "${server}"`,
      risk: 'Server type is revealed but no specific version is exposed.',
      owasp: 'A05:2021 - Security Misconfiguration',
      remediation: 'Consider removing or genericizing the Server header entirely for defense-in-depth.',
      rawValue: server,
    };
  }

  return {
    id: 'server-disclosure', name: 'Server Version Disclosure', category: 'disclosure',
    status: 'warn', score: 40, weight: 5,
    description: 'The Server HTTP header can reveal the web server software and version, aiding attackers in targeting known CVEs.',
    details: `Server header reveals software and version: "${server}"\nAttackers can cross-reference this version against public CVE databases.`,
    risk: 'Knowing the exact server version allows targeted exploitation of known unpatched vulnerabilities.',
    owasp: 'A05:2021 - Security Misconfiguration',
    remediation: 'nginx: add "server_tokens off;" to nginx.conf\nApache: set "ServerTokens Prod" and "ServerSignature Off" in httpd.conf\nExpress: use the "helmet" package which removes X-Powered-By\nCDN/Load balancer: consult your provider\'s docs for header suppression',
    rawValue: server,
  };
}

function checkTechDisclosure(headers: ScanContext['responseHeaders']): ScanResult {
  const xPoweredBy = getHeader(headers, 'x-powered-by');
  const xGenerator = getHeader(headers, 'x-generator');
  const revealed   = [xPoweredBy, xGenerator].filter(Boolean) as string[];

  if (revealed.length === 0) {
    return {
      id: 'tech-disclosure', name: 'Technology Stack Disclosure', category: 'disclosure',
      status: 'pass', score: 100, weight: 4,
      description: 'Headers like X-Powered-By and X-Generator reveal the backend technology stack, helping attackers target framework-specific vulnerabilities.',
      details: 'No X-Powered-By or X-Generator headers found.',
      risk: 'No technology stack information is disclosed.',
      owasp: 'A05:2021 - Security Misconfiguration',
      remediation: 'No action needed.',
    };
  }

  const disclosure = revealed.map(v => `"${v}"`).join(', ');
  return {
    id: 'tech-disclosure', name: 'Technology Stack Disclosure', category: 'disclosure',
    status: 'warn', score: 50, weight: 4,
    description: 'Headers like X-Powered-By and X-Generator reveal the backend technology stack, helping attackers target framework-specific vulnerabilities.',
    details: `Technology headers found: ${disclosure}\nThese reveal the backend framework/language and sometimes specific versions.`,
    risk: 'Knowledge of the exact framework enables targeted attacks against known framework-specific vulnerabilities and misconfigurations.',
    owasp: 'A05:2021 - Security Misconfiguration',
    remediation: 'Express/Node.js: app.disable("x-powered-by") or use helmet()\nPHP: expose_php = Off in php.ini\nASP.NET: remove from web.config or use a response filter\nWordPress: use a security plugin to remove X-Generator',
    rawValue: revealed.join(', '),
  };
}

function checkHttpTrace(
  probe: { statusCode: number; timedOut: boolean; error: string | null }
): ScanResult {
  if (probe.timedOut || probe.error || probe.statusCode === 0) {
    return {
      id: 'http-trace', name: 'HTTP TRACE Method', category: 'disclosure',
      status: 'info', score: 100, weight: 0,
      description: 'The HTTP TRACE method echoes the incoming request — if enabled, it can facilitate Cross-Site Tracing (XST) attacks.',
      details: 'TRACE method probe was inconclusive (timeout or connection error).',
      risk: 'N/A',
      owasp: 'A05:2021 - Security Misconfiguration',
      remediation: 'Disable TRACE on your web server. Apache: TraceEnable Off; nginx: no explicit config needed (nginx disables it by default).',
    };
  }

  if (probe.statusCode === 200) {
    return {
      id: 'http-trace', name: 'HTTP TRACE Method', category: 'disclosure',
      status: 'fail', score: 0, weight: 7,
      description: 'The HTTP TRACE method echoes the incoming request — if enabled, it can facilitate Cross-Site Tracing (XST) attacks.',
      details: 'TRACE request returned HTTP 200. The server echoes the full request, including any Authorization or Cookie headers sent by the browser.',
      risk: 'Cross-Site Tracing (XST) can be used in combination with XSS to steal HttpOnly cookies and Authorization headers that scripts normally cannot access.',
      owasp: 'A05:2021 - Security Misconfiguration',
      remediation: 'Apache: add "TraceEnable Off" to httpd.conf or .htaccess\nnginx: TRACE is disabled by default; if enabled, remove the allowance\nIIS: set allowTrace="false" in system.webServer\nNode.js/Express: explicitly return 405 for TRACE requests',
      rawValue: 'HTTP 200 on TRACE request',
    };
  }

  return {
    id: 'http-trace', name: 'HTTP TRACE Method', category: 'disclosure',
    status: 'pass', score: 100, weight: 7,
    description: 'The HTTP TRACE method echoes the incoming request — if enabled, it can facilitate Cross-Site Tracing (XST) attacks.',
    details: `TRACE request returned HTTP ${probe.statusCode} — method is disabled or not supported.`,
    risk: 'TRACE is disabled. No XST risk.',
    owasp: 'A05:2021 - Security Misconfiguration',
    remediation: 'No action needed.',
    rawValue: `HTTP ${probe.statusCode}`,
  };
}

function checkGitExposure(
  probe: { statusCode: number; timedOut: boolean; error: string | null },
  finalUrl: string
): ScanResult {
  const path = '/.git/HEAD';
  const probed = new URL(path, finalUrl).href;

  if (probe.statusCode === 200) {
    return {
      id: 'git-exposure', name: '.git Directory Exposure', category: 'disclosure',
      status: 'fail', score: 0, weight: 10,
      description: 'If the .git directory is accessible from the web, attackers can download your entire source code history, including deleted secrets.',
      details: `CRITICAL: ${probed} returned HTTP 200.\nThe .git directory is publicly accessible. Attackers can reconstruct the entire repository — including all commits, branches, and deleted files (even passwords removed in later commits).`,
      risk: 'Complete source code disclosure. Hardcoded secrets, API keys, database credentials, and business logic can be extracted from git history even if they were later removed from the codebase.',
      owasp: 'A02:2021 - Cryptographic Failures',
      remediation: 'Immediately block access to .git in your web server config:\nnginx: location ~ /\\.git { deny all; return 404; }\nApache: <Directory ".git"> Deny from all </Directory>\nVerify no other dot-directories (.env, .svn, .hg) are accessible.\nConsider rotating any credentials that may have appeared in git history.',
      rawValue: `${probed} → HTTP ${probe.statusCode}`,
    };
  }

  if (probe.statusCode === 403) {
    return {
      id: 'git-exposure', name: '.git Directory Exposure', category: 'disclosure',
      status: 'warn', score: 40, weight: 10,
      description: 'If the .git directory is accessible from the web, attackers can download your entire source code history, including deleted secrets.',
      details: `${probed} returned HTTP 403 (Forbidden).\nThe .git directory exists on the web root but access is currently blocked. This is better than 200, but the preferred state is 404 (no indication the directory exists).`,
      risk: 'The existence of a .git directory is confirmed even if access is blocked. This is a strong signal to attackers that the web root contains source code.',
      owasp: 'A02:2021 - Cryptographic Failures',
      remediation: 'Configure your web server to return 404 (not 403) for .git to avoid confirming its existence. Better yet, ensure .git is never deployed to web-accessible directories.',
      rawValue: `${probed} → HTTP 403`,
    };
  }

  return {
    id: 'git-exposure', name: '.git Directory Exposure', category: 'disclosure',
    status: 'pass', score: 100, weight: 10,
    description: 'If the .git directory is accessible from the web, attackers can download your entire source code history, including deleted secrets.',
    details: probe.timedOut || probe.error
      ? `Probe to ${path} timed out or errored — likely not present.`
      : `${probed} returned HTTP ${probe.statusCode} — .git directory is not accessible.`,
    risk: 'No .git exposure detected.',
    owasp: 'A02:2021 - Cryptographic Failures',
    remediation: 'No action needed. Continue to ensure .git is excluded from deployment.',
  };
}

function checkEnvExposure(
  probe: { statusCode: number; timedOut: boolean; error: string | null },
  finalUrl: string
): ScanResult {
  const path = '/.env';
  const probed = new URL(path, finalUrl).href;

  if (probe.statusCode === 200) {
    return {
      id: 'env-exposure', name: '.env File Exposure', category: 'disclosure',
      status: 'fail', score: 0, weight: 10,
      description: 'The .env file typically contains database passwords, API keys, and other secrets. If accessible from the web, all credentials are compromised.',
      details: `CRITICAL: ${probed} returned HTTP 200.\nThe .env file is publicly readable. All secrets in it — database credentials, API keys, session secrets — are compromised.`,
      risk: 'Complete credential compromise. Any secrets stored in .env are now in attacker hands. This typically leads to database compromise, third-party account takeover, or full application compromise.',
      owasp: 'A02:2021 - Cryptographic Failures',
      remediation: '1. IMMEDIATELY rotate every credential and secret in the .env file.\n2. Block .env at your web server:\n   nginx: location ~ /\\.env { deny all; return 404; }\n   Apache: <Files ".env"> Require all denied </Files>\n3. Never deploy .env files to web-accessible directories.\n4. Add .env to .gitignore and verify it was never committed.',
      rawValue: `${probed} → HTTP ${probe.statusCode}`,
    };
  }

  if (probe.statusCode === 403) {
    return {
      id: 'env-exposure', name: '.env File Exposure', category: 'disclosure',
      status: 'warn', score: 40, weight: 10,
      description: 'The .env file typically contains database passwords, API keys, and other secrets. If accessible from the web, all credentials are compromised.',
      details: `${probed} returned HTTP 403. The .env file exists but is currently access-controlled.\nThis confirms the file is in the web root, which is not ideal.`,
      risk: 'A 403 confirms the file exists. A misconfiguration change could expose it.',
      owasp: 'A02:2021 - Cryptographic Failures',
      remediation: 'Configure the server to return 404 for .env (not 403). Ideally, move .env outside the web root entirely.',
      rawValue: `${probed} → HTTP 403`,
    };
  }

  return {
    id: 'env-exposure', name: '.env File Exposure', category: 'disclosure',
    status: 'pass', score: 100, weight: 10,
    description: 'The .env file typically contains database passwords, API keys, and other secrets. If accessible from the web, all credentials are compromised.',
    details: probe.timedOut || probe.error
      ? `Probe to ${path} timed out or errored — likely not present.`
      : `${probed} returned HTTP ${probe.statusCode} — .env file is not accessible.`,
    risk: 'No .env exposure detected.',
    owasp: 'A02:2021 - Cryptographic Failures',
    remediation: 'No action needed. Continue to keep .env outside web-accessible directories.',
  };
}

function checkSecurityTxt(
  probe: { statusCode: number; timedOut: boolean; error: string | null }
): ScanResult {
  if (probe.statusCode === 200) {
    return {
      id: 'security-txt', name: 'security.txt (RFC 9116)', category: 'disclosure',
      status: 'pass', score: 100, weight: 3,
      description: 'A security.txt file at /.well-known/security.txt provides contact information for responsible disclosure of security vulnerabilities.',
      details: '/.well-known/security.txt is present. Security researchers can find your disclosure policy and contact.',
      risk: 'Good practice — security researchers can report vulnerabilities responsibly.',
      owasp: 'A05:2021 - Security Misconfiguration',
      remediation: 'No action needed. Keep the security.txt file updated with current contacts and policy URLs.',
    };
  }

  return {
    id: 'security-txt', name: 'security.txt (RFC 9116)', category: 'disclosure',
    status: 'info', score: 100, weight: 3,
    description: 'A security.txt file at /.well-known/security.txt provides contact information for responsible disclosure of security vulnerabilities.',
    details: '/.well-known/security.txt is not present. This is not a vulnerability, but it makes it harder for security researchers to report issues responsibly.',
    risk: 'Without security.txt, researchers may not know how to contact you, delaying disclosure of real vulnerabilities.',
    owasp: 'A05:2021 - Security Misconfiguration',
    remediation: 'Create a security.txt file at /.well-known/security.txt:\nContact: mailto:security@yourdomain.com\nExpires: 2026-12-31T23:59:59Z\nPreferred-Languages: en\nUse https://securitytxt.org/ to generate one.',
  };
}
