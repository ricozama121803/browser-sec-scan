import type { ScanReport } from '@/types/scan';

function toBase64url(buf: ArrayBuffer): string {
  let binary = '';
  const bytes = new Uint8Array(buf);
  for (let i = 0; i < bytes.length; i += 8192)
    binary += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

function fromBase64url(encoded: string): Uint8Array {
  const base64 = encoded.replace(/-/g, '+').replace(/_/g, '/');
  const padded = base64 + '=='.slice(0, (4 - base64.length % 4) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export async function encodeReport(report: ScanReport): Promise<string> {
  const json = JSON.stringify(report);
  const input = new TextEncoder().encode(json);
  const cs = new CompressionStream('gzip');
  const writer = cs.writable.getWriter();
  writer.write(input);
  writer.close();
  const buf = await new Response(cs.readable).arrayBuffer();
  return toBase64url(buf);
}

export async function decodeReport(encoded: string): Promise<ScanReport> {
  const raw = fromBase64url(encoded);
  // Copy into a plain ArrayBuffer so TypeScript's strict types are satisfied
  const buf = new ArrayBuffer(raw.byteLength);
  new Uint8Array(buf).set(raw);
  const ds = new DecompressionStream('gzip');
  const writer = ds.writable.getWriter();
  writer.write(new Uint8Array(buf));
  writer.close();
  const text = await new Response(ds.readable).text();
  return JSON.parse(text) as ScanReport;
}
