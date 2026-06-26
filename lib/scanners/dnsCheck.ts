import { promises as dns } from 'dns';
import type { ScanResult } from '@/types/scan';

export async function runDnsCheck(hostname: string): Promise<ScanResult[]> {
  const [caaSettled, spfSettled, dmarcSettled] = await Promise.allSettled([
    dns.resolveCaa(hostname) as Promise<NodoCaa[]>,
    dns.resolveTxt(hostname),
    dns.resolveTxt(`_dmarc.${hostname}`),
  ]);

  return [checkCaa(caaSettled), checkSpf(spfSettled, hostname), checkDmarc(dmarcSettled)];
}

// Node's dns.CaaRecord uses {critical, issue?, issuewild?, iodef?} — map to a normalized shape
type NodoCaa = { critical: number; issue?: string; issuewild?: string; iodef?: string };

function caaToString(r: NodoCaa): string {
  const tag = 'issue' in r ? `issue "${r.issue}"` : 'issuewild' in r ? `issuewild "${r.issuewild}"` : `iodef "${r.iodef}"`;
  return `${r.critical ? '! ' : ''}${tag}`;
}

function checkCaa(
  settled: PromiseSettledResult<NodoCaa[]>
): ScanResult {
  if (settled.status === 'rejected') {
    const code = (settled.reason as NodeJS.ErrnoException)?.code;
    if (code === 'ENODATA' || code === 'ENOTFOUND' || code === 'ESERVFAIL') {
      return {
        id: 'dns-caa', name: 'DNS CAA Records', category: 'dns',
        status: 'fail', score: 0, weight: 5,
        description: 'CAA DNS records restrict which Certificate Authorities can issue TLS certificates for your domain.',
        details: 'No CAA records found. Any Certificate Authority can issue a certificate for this domain without restriction.',
        risk: 'Without CAA records, attackers who compromise a CA can issue fraudulent certificates for your domain, enabling MITM attacks even with valid-looking TLS.',
        owasp: 'A02:2021 - Cryptographic Failures',
        remediation: 'Add a CAA record to your DNS zone. Example:\nexample.com. CAA 0 issue "letsencrypt.org"\nexample.com. CAA 0 issuewild "letsencrypt.org"\nexample.com. CAA 0 iodef "mailto:security@example.com"',
      };
    }
    return {
      id: 'dns-caa', name: 'DNS CAA Records', category: 'dns',
      status: 'info', score: 100, weight: 0,
      description: 'CAA DNS records restrict which Certificate Authorities can issue TLS certificates for your domain.',
      details: `DNS query for CAA records failed: ${(settled.reason as Error)?.message ?? 'unknown error'}. Result is inconclusive.`,
      risk: 'N/A', remediation: 'Check DNS resolver connectivity and try again.',
    };
  }

  const records = settled.value;
  if (!records || records.length === 0) {
    return {
      id: 'dns-caa', name: 'DNS CAA Records', category: 'dns',
      status: 'fail', score: 0, weight: 5,
      description: 'CAA DNS records restrict which Certificate Authorities can issue TLS certificates for your domain.',
      details: 'No CAA records found on this domain.',
      risk: 'Any CA can issue certificates for this domain without restriction.',
      owasp: 'A02:2021 - Cryptographic Failures',
      remediation: 'Add CAA records to your DNS zone to restrict certificate issuance to your trusted CA(s).',
    };
  }

  const summary = records.map(caaToString).join(', ');
  return {
    id: 'dns-caa', name: 'DNS CAA Records', category: 'dns',
    status: 'pass', score: 100, weight: 5,
    description: 'CAA DNS records restrict which Certificate Authorities can issue TLS certificates for your domain.',
    details: `CAA records found (${records.length}): ${summary}`,
    risk: 'Certificate issuance is restricted to authorized CAs.',
    owasp: 'A02:2021 - Cryptographic Failures',
    remediation: 'No action needed.',
    rawValue: summary,
  };
}

function checkSpf(
  settled: PromiseSettledResult<string[][]>,
  hostname: string
): ScanResult {
  const base = {
    id: 'dns-spf', name: 'SPF Record', category: 'dns' as const,
    weight: 6,
    description: 'SPF (Sender Policy Framework) specifies which mail servers are authorized to send email on behalf of your domain.',
    owasp: 'A05:2021 - Security Misconfiguration',
  };

  if (settled.status === 'rejected') {
    const code = (settled.reason as NodeJS.ErrnoException)?.code;
    if (code === 'ENODATA') {
      return { ...base, status: 'fail', score: 10, details: `No TXT records found for ${hostname}. SPF is not configured.`, risk: 'Attackers can spoof email from your domain, enabling phishing attacks that appear to come from your organization.', remediation: 'Add an SPF TXT record to your DNS:\nexample.com. TXT "v=spf1 include:_spf.example.com -all"\nUse -all (fail) rather than ~all (softfail) for maximum enforcement.' };
    }
    return { ...base, status: 'info', score: 100, weight: 0, details: `DNS query failed: ${(settled.reason as Error)?.message}`, risk: 'N/A', remediation: 'Check DNS resolver connectivity.' };
  }

  const allTxt = settled.value.map(a => a.join('')).join('\n');
  const spfRecord = settled.value.map(a => a.join('')).find(r => /^v=spf1\b/i.test(r));

  if (!spfRecord) {
    return { ...base, status: 'fail', score: 10, details: `No SPF record found in TXT records for ${hostname}.${allTxt ? `\nExisting TXT records:\n${allTxt.substring(0, 200)}` : ''}`, risk: 'Attackers can spoof email from your domain to conduct phishing attacks.', remediation: 'Add an SPF TXT record: v=spf1 [mechanisms] -all' };
  }

  if (/\+all\b/.test(spfRecord)) {
    return { ...base, status: 'fail', score: 0, details: `SPF record contains "+all" — all mail servers are authorized to send on your behalf:\n${spfRecord}`, risk: '+all defeats SPF entirely. Attackers can still spoof your domain from any server.', remediation: 'Replace "+all" with "-all" (hard fail) or at minimum "~all" (soft fail).', rawValue: spfRecord };
  }

  if (/\?all\b/.test(spfRecord) || !/\ball\b/.test(spfRecord)) {
    return { ...base, status: 'warn', score: 40, details: `SPF record lacks a definitive "all" mechanism or uses "?all" (neutral):\n${spfRecord}`, risk: 'Neutral or missing "all" provides weak enforcement — non-compliant mail may not be rejected.', remediation: 'Add "-all" at the end of your SPF record for hard fail enforcement.', rawValue: spfRecord };
  }

  if (/~all\b/.test(spfRecord)) {
    return { ...base, status: 'warn', score: 50, details: `SPF record uses "~all" (softfail). Non-compliant mail is flagged but not rejected:\n${spfRecord}`, risk: 'Softfail may send spoofed email to spam rather than rejecting it outright.', remediation: 'Consider upgrading to "-all" (hard fail) once you are confident all legitimate senders are in your SPF record.', rawValue: spfRecord };
  }

  return { ...base, status: 'pass', score: 100, details: `SPF record with hard fail (-all) found:\n${spfRecord}`, risk: 'Email spoofing from unauthorized servers will be rejected.', remediation: 'No action needed. Ensure your SPF record stays up to date as you add/remove mail servers.', rawValue: spfRecord };
}

function checkDmarc(
  settled: PromiseSettledResult<string[][]>
): ScanResult {
  const base = {
    id: 'dns-dmarc', name: 'DMARC Record', category: 'dns' as const,
    weight: 6,
    description: 'DMARC (Domain-based Message Authentication) builds on SPF and DKIM to specify how receiving mail servers should handle unauthenticated email.',
    owasp: 'A05:2021 - Security Misconfiguration',
  };

  if (settled.status === 'rejected') {
    return { ...base, status: 'fail', score: 0, details: 'No DMARC record found (_dmarc TXT record does not exist).', risk: 'Without DMARC, spoofed emails that bypass SPF/DKIM checks may reach recipients\' inboxes. You also receive no reports of abuse.', remediation: 'Add a DMARC TXT record at _dmarc.yourdomain.com:\n_dmarc.example.com. TXT "v=DMARC1; p=reject; rua=mailto:dmarc@example.com; ruf=mailto:dmarc@example.com; fo=1"' };
  }

  const dmarcRecord = settled.value.map(a => a.join('')).find(r => /^v=DMARC1\b/i.test(r));
  if (!dmarcRecord) {
    return { ...base, status: 'fail', score: 0, details: 'No DMARC record found (no TXT record starting with "v=DMARC1" at _dmarc subdomain).', risk: 'Without DMARC, spoofed emails may reach recipients and you receive no abuse reports.', remediation: 'Add a DMARC TXT record at _dmarc.yourdomain.com.' };
  }

  const pMatch = dmarcRecord.match(/\bp=(\w+)/i);
  const policy  = pMatch?.[1]?.toLowerCase();

  if (!policy) {
    return { ...base, status: 'warn', score: 40, details: `DMARC record found but missing "p=" policy:\n${dmarcRecord}`, risk: 'A DMARC record without a policy has no enforcement effect.', remediation: 'Add p=reject or p=quarantine to your DMARC record.', rawValue: dmarcRecord };
  }

  if (policy === 'none') {
    return { ...base, status: 'fail', score: 30, details: `DMARC record found but policy is "p=none" (monitoring only — no enforcement):\n${dmarcRecord}`, risk: 'p=none reports unauthenticated email but does not block or quarantine it. Spoofed email can still reach inboxes.', remediation: 'After reviewing DMARC reports, upgrade to p=quarantine, then p=reject.', rawValue: dmarcRecord };
  }

  if (policy === 'quarantine') {
    return { ...base, status: 'warn', score: 70, details: `DMARC record with p=quarantine found:\n${dmarcRecord}`, risk: 'Quarantine sends suspicious email to spam, but does not reject it outright.', remediation: 'Consider upgrading to p=reject once you are confident your legitimate mail passes DMARC checks.', rawValue: dmarcRecord };
  }

  if (policy === 'reject') {
    return { ...base, status: 'pass', score: 100, details: `DMARC record with p=reject found:\n${dmarcRecord}`, risk: 'Spoofed emails that fail DMARC are rejected at the receiving server.', remediation: 'No action needed. Ensure rua/ruf report addresses are monitored.', rawValue: dmarcRecord };
  }

  return { ...base, status: 'warn', score: 50, details: `DMARC record with unrecognized policy "${policy}":\n${dmarcRecord}`, risk: 'Unrecognized DMARC policy may be treated as "none" by receiving servers.', remediation: 'Use p=none, p=quarantine, or p=reject.', rawValue: dmarcRecord };
}
