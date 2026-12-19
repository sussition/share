import type { Env } from '../types';
import { getLink } from '../kv';
import { sha256Hex } from '../crypto';
import { jsonError, jsonOk, isRateLimited } from '../security';

/**
 * Click stats for a short link. Requires `Authorization: Bearer <stats_token>`,
 * the token returned when the link was created. A missing or wrong token gets
 * the same 404 as an unknown slug, so the endpoint doesn't confirm which slugs exist.
 */
export async function handleLinkInfo(slug: string, env: Env, request: Request): Promise<Response> {
  if (await isRateLimited(env.META_LIMITER, request)) {
    return jsonError('rate_limited', 429);
  }

  const token = request.headers.get('authorization')?.match(/^Bearer\s+(\S+)$/i)?.[1];
  if (!token) {
    return jsonError('not_found', 404);
  }

  const result = await getLink(slug, env);
  if (!result.ok || !result.stored.k || result.stored.k !== (await sha256Hex(token))) {
    return jsonError('not_found', 404);
  }

  const { stored } = result;
  return jsonOk({ url: stored.u, clicks: stored.c, created: stored.t });
}
