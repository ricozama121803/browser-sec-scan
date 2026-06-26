import https from 'https';
import http from 'http';

export interface ProbeResult {
  statusCode: number;
  timedOut: boolean;
  error: string | null;
}

export function probeUrl(url: URL, method = 'HEAD', timeoutMs = 4_000): Promise<ProbeResult> {
  return new Promise((resolve) => {
    let settled = false;
    let timedOut = false;

    const settle = (result: ProbeResult) => {
      if (!settled) { settled = true; resolve(result); }
    };

    const isHttps = url.protocol === 'https:';
    const mod = isHttps ? https : http;
    const port = url.port ? parseInt(url.port, 10) : (isHttps ? 443 : 80);

    const req = mod.request(
      {
        hostname: url.hostname,
        port,
        method,
        path: (url.pathname || '/') + url.search,
        timeout: timeoutMs,
        rejectUnauthorized: false,
        headers: {
          'User-Agent': 'Mozilla/5.0 (compatible; BrowserSecScanner/1.0)',
          'Connection': 'close',
        },
      },
      (res) => {
        res.resume(); // drain body — we only care about status
        settle({ statusCode: res.statusCode ?? 0, timedOut: false, error: null });
      }
    );

    req.on('timeout', () => {
      timedOut = true;
      req.destroy();
      settle({ statusCode: 0, timedOut: true, error: 'Request timed out' });
    });

    req.on('error', (err) => {
      if (!timedOut) {
        settle({ statusCode: 0, timedOut: false, error: err.message });
      }
    });

    req.end();
  });
}
