import { NextRequest, NextResponse } from 'next/server';
import { runScan } from '@/lib/scanner';
import { SSRFError } from '@/lib/ssrf';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest): Promise<NextResponse> {
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body.' }, { status: 400 });
  }

  if (!body || typeof body !== 'object' || !('url' in body)) {
    return NextResponse.json({ error: 'Request body must be { url: string }' }, { status: 400 });
  }

  const rawUrl = (body as Record<string, unknown>).url;
  if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0) {
    return NextResponse.json({ error: 'url must be a non-empty string.' }, { status: 400 });
  }

  const trimmed = rawUrl.trim();
  // Preserve any existing scheme so protocol validation can reject non-http ones
  const normalized = trimmed.includes('://')
    ? trimmed
    : `https://${trimmed}`;

  try {
    const report = await runScan(normalized);
    return NextResponse.json(report, { status: 200 });
  } catch (err: unknown) {
    if (err instanceof SSRFError) {
      return NextResponse.json({ error: err.message }, { status: 422 });
    }

    const msg = err instanceof Error ? err.message : 'Unknown error';
    const userMessage =
      msg.includes('timed out') || msg.includes('ETIMEDOUT')
        ? 'The target site did not respond within 10 seconds.'
        : msg.includes('ECONNREFUSED')
        ? 'Connection was refused. The server may be down or blocking external connections.'
        : msg.includes('ENOTFOUND') || msg.includes('ENODATA')
        ? 'The hostname could not be resolved. Check the URL for typos.'
        : msg.includes('Too many redirects')
        ? 'The site has too many redirects (more than 5).'
        : msg.includes('Redirect target')
        ? 'A redirect pointed to a private or reserved IP address.'
        : `Scan failed: ${msg}`;

    return NextResponse.json({ error: userMessage }, { status: 502 });
  }
}
