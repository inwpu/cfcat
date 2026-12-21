import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { serve } from '@hono/node-server';
import { serveStatic } from '@hono/node-server/serve-static';
import { Hono } from 'hono';
import { apiApp } from './app.ts';
import { isAllowedLocalHostHeader, isLoopbackBindHost } from './security.ts';

const allowNonLoopback = process.env.CFCAT_ALLOW_NON_LOOPBACK === '1';
const port = Number(process.env.PORT || 8787);
const hostname = process.env.HOST?.trim() || '127.0.0.1';

if (!isLoopbackBindHost(hostname) && !allowNonLoopback) {
  console.error(
    `[cfcat] Refusing to bind Studio workbench to non-loopback address "${hostname}". ` +
      'Local Studio is strictly private-only (127.0.0.1, ::1, localhost) to protect local Wrangler sessions and Cloudflare API tokens. ' +
      'Set CFCAT_ALLOW_NON_LOOPBACK=1 only if you explicitly run behind an authenticated private tunnel.'
  );
  process.exit(1);
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const candidateClientDirs = [
  path.resolve(__dirname, 'client'),
  path.resolve(__dirname, '..', 'dist', 'client'),
  path.resolve(__dirname, '..', '..', 'dist', 'client'),
  path.resolve(process.cwd(), 'dist', 'client'),
];
const clientDir = candidateClientDirs.find((d) => fs.existsSync(path.join(d, 'index.html'))) || null;

const app = new Hono();

if (!allowNonLoopback) {
  app.use('*', async (c, next) => {
    const rawHost = c.req.header('host') ?? new URL(c.req.url).host;
    if (!isAllowedLocalHostHeader(rawHost)) {
      return c.json({ ok: false, error: 'Forbidden host header' }, 403);
    }
    await next();
  });
}

app.route('/', apiApp);

if (clientDir) {
  app.use('/*', serveStatic({ root: path.relative(process.cwd(), clientDir) || '.' }));
  app.get('*', (c) => {
    const idx = path.join(clientDir, 'index.html');
    if (fs.existsSync(idx)) return c.html(fs.readFileSync(idx, 'utf8'));
    return c.text('Not Found', 404);
  });
}

console.log(`[cfcat] Private Studio listening at http://${hostname}:${port}`);

serve({ fetch: app.fetch, port, hostname });
