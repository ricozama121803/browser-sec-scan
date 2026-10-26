import { promises as dns } from 'dns';
import { isIPv4, isIPv6 } from 'net';

const ALLOWED_PORTS = new Set([80, 443, 81, 8080, 8443, 8000, 8008, 8888, 3000, 4000, 5000, 9000]);

export class SSRFError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SSRFError';
  }
}

function ipv4ToUint32(ip: string): number {
  return ip.split('.').reduce((acc, octet) => (acc << 8) + parseInt(octet, 10), 0) >>> 0;
}

const IPV4_PRIVATE_RANGES: [number, number][] = [
  [ipv4ToUint32('10.0.0.0'),    ipv4ToUint32('10.255.255.255')],
  [ipv4ToUint32('172.16.0.0'),  ipv4ToUint32('172.31.255.255')],
  [ipv4ToUint32('192.168.0.0'), ipv4ToUint32('192.168.255.255')],
  [ipv4ToUint32('127.0.0.0'),   ipv4ToUint32('127.255.255.255')],
  [ipv4ToUint32('169.254.0.0'), ipv4ToUint32('169.254.255.255')],
  [ipv4ToUint32('100.64.0.0'),  ipv4ToUint32('100.127.255.255')],
  [ipv4ToUint32('0.0.0.0'),     ipv4ToUint32('0.255.255.255')],
  [ipv4ToUint32('240.0.0.0'),   ipv4ToUint32('255.255.255.255')],
  [ipv4ToUint32('224.0.0.0'),   ipv4ToUint32('239.255.255.255')],
];

function isPrivateIPv4(ip: string): boolean {
  const n = ipv4ToUint32(ip);
  return IPV4_PRIVATE_RANGES.some(([start, end]) => n >= start && n <= end);
}

function isPrivateIPv6(ip: string): boolean {
  const lower = ip.toLowerCase();
  if (lower === '::1') return true;
  if (/^f[cd][0-9a-f]{2}:/.test(lower)) return true;
  if (/^fe[89ab][0-9a-f]:/.test(lower)) return true;
  const mapped = lower.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) return isPrivateIPv4(mapped[1]);
  return false;
}

export function isPrivateIP(ip: string): boolean {
  if (isIPv4(ip)) return isPrivateIPv4(ip);
  const bare = ip.replace(/^\[|\]$/g, '');
  if (isIPv6(bare)) return isPrivateIPv6(bare);
  return true;
}

export async function validateUrlForScan(rawUrl: string): Promise<{
  url: URL;
  hostname: string;
  port: number;
  resolvedIP: string;
}> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new SSRFError('Invalid URL format.');
  }

  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new SSRFError('Only HTTP and HTTPS URLs are allowed.');
  }

  const port = parsed.port
    ? parseInt(parsed.port, 10)
    : parsed.protocol === 'https:' ? 443 : 80;

  if (!ALLOWED_PORTS.has(port)) {
    throw new SSRFError(`Port ${port} is not allowed. Permitted ports: 80, 443, 81, 8080, 8443, 8000, 8008, 8888, 3000, 4000, 5000, 9000.`);
  }

  const hostname = parsed.hostname;

  let addresses: { address: string; family: number }[];
  try {
    addresses = await dns.lookup(hostname, { all: true });
  } catch (e: unknown) {
    const err = e as NodeJS.ErrnoException;
    if (err.code === 'ENOTFOUND') throw new SSRFError(`Hostname "${hostname}" could not be resolved.`);
    if (err.code === 'ENODATA') throw new SSRFError(`No DNS records found for "${hostname}".`);
    throw new SSRFError(`DNS resolution failed: ${err.message}`);
  }

  if (!addresses || addresses.length === 0) {
    throw new SSRFError('Hostname resolved to no addresses.');
  }

  for (const { address } of addresses) {
    if (isPrivateIP(address)) {
      throw new SSRFError(
        `"${hostname}" resolves to a private or reserved IP address (${address}). Scanning internal hosts is not permitted.`
      );
    }
  }

  return { url: parsed, hostname, port, resolvedIP: addresses[0].address };
}
