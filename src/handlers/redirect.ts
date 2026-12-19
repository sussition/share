import type { Env } from '../types';
import { getLink } from '../kv';
import { jsonError } from '../security';

export async function handleRedirect(
  slug: string,
  env: Env,
  ctx: ExecutionContext,
): Promise<Response> {
  const result = await getLink(slug, env);
  if (!result.ok) {
    return jsonError('not_found', 404);
  }

  const { stored, key } = result;

  ctx.waitUntil(
    env.SECRETS.put(key, JSON.stringify({ ...stored, c: stored.c + 1 })),
  );

  // 302 + no-store rather than 301: browsers cache a 301 indefinitely, so
  // removing an abusive link would not stop the redirect for anyone who
  // already followed it.
  return new Response(null, {
    status: 302,
    headers: { Location: stored.u, 'Cache-Control': 'no-store' },
  });
}
