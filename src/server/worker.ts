import { Hono } from 'hono';
import { apiApp } from './app.ts';

type Bindings = {
  ASSETS?: { fetch: (request: Request) => Promise<Response> };
};

const app = new Hono<{ Bindings: Bindings }>();
app.route('/', apiApp);

app.all('*', async (c) => {
  if (c.env?.ASSETS) return c.env.ASSETS.fetch(c.req.raw);
  return c.text('Not Found', 404);
});

export default app;
