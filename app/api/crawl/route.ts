import { validateUrlForScan } from '@/lib/ssrf';
import { crawl } from '@/lib/crawler';
import { runCrawlerChecks } from '@/lib/crawlerChecks';
import type { CrawledPage } from '@/lib/crawler';

export const runtime  = 'nodejs';
export const dynamic  = 'force-dynamic';

// In-memory per-IP rate limit (reset on server restart)
const lastCrawlByIp = new Map<string, number>();
const RATE_LIMIT_MS = 30_000;

function getIp(req: Request): string {
  return req.headers.get('x-forwarded-for')?.split(',')[0]?.trim()
    ?? req.headers.get('x-real-ip')
    ?? 'unknown';
}

export async function POST(req: Request): Promise<Response> {
  let body: unknown;
  try { body = await req.json(); }
  catch { return Response.json({ error: 'Invalid JSON body' }, { status: 400 }); }

  const { url, maxPages = 20, maxDepth = 3, authorized } = body as Record<string, unknown>;

  if (!authorized) {
    return Response.json({ error: 'Authorization required. You must confirm you own or have permission to scan this target.' }, { status: 403 });
  }

  if (typeof url !== 'string' || !url) {
    return Response.json({ error: 'url is required' }, { status: 422 });
  }

  // SSRF validation
  try { await validateUrlForScan(url); }
  catch (e) {
    return Response.json({ error: `URL validation failed: ${(e as Error).message}` }, { status: 422 });
  }

  // Rate limit per IP
  const ip = getIp(req);
  const lastCrawl = lastCrawlByIp.get(ip) ?? 0;
  if (Date.now() - lastCrawl < RATE_LIMIT_MS) {
    const waitSec = Math.ceil((RATE_LIMIT_MS - (Date.now() - lastCrawl)) / 1000);
    return Response.json({ error: `Rate limited — please wait ${waitSec}s before starting another crawl.` }, { status: 429 });
  }
  lastCrawlByIp.set(ip, Date.now());

  const cappedPages = Math.min(Number(maxPages) || 20, 50);
  const cappedDepth = Math.min(Number(maxDepth) || 3, 5);

  const encoder = new TextEncoder();
  const pages: CrawledPage[] = [];
  const ac = new AbortController();

  const stream = new ReadableStream({
    async start(controller) {
      const send = (obj: unknown) => {
        try { controller.enqueue(encoder.encode(`data: ${JSON.stringify(obj)}\n\n`)); }
        catch { /* client disconnected */ }
      };

      try {
        for await (const event of crawl(
          { startUrl: url, maxPages: cappedPages, maxDepth: cappedDepth },
          ac.signal
        )) {
          if (event.type === 'page') pages.push(event.page);
          if (event.type === 'done') {
            // Send findings BEFORE done so the client has them when onComplete fires
            const findings = runCrawlerChecks(pages, url);
            send({ type: 'findings', findings });
          }
          send(event);
        }
      } catch (err) {
        send({ type: 'error', url, message: (err as Error).message });
      } finally {
        controller.close();
      }
    },
    cancel() { ac.abort(); },
  });

  return new Response(stream, {
    headers: {
      'Content-Type':  'text/event-stream',
      'Cache-Control': 'no-cache',
      'Connection':    'keep-alive',
    },
  });
}
