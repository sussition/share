import type { Env } from '../types';
import { jsonError, jsonOk, isRateLimited } from '../security';
import { secretStub } from '../kv';

export async function handleRetrieve(id: string, env: Env, request: Request): Promise<Response> {
  if (await isRateLimited(env.READ_SECRET_LIMITER, request)) {
    return jsonError('rate_limited', 429);
  }

  const result = await secretStub(id, env).consume(id);
  if (!result.ok) {
    return jsonError(result.status === 410 ? 'expired' : 'not_found', result.status);
  }

  return jsonOk({ c: result.c, remaining: result.remaining });
}

export async function handleMeta(id: string, env: Env, request: Request): Promise<Response> {
  if (await isRateLimited(env.META_LIMITER, request)) {
    return jsonError('rate_limited', 429);
  }

  const result = await secretStub(id, env).peek(id);
  if (!result.ok) {
    return jsonError(result.status === 410 ? 'expired' : 'not_found', result.status);
  }

  return jsonOk({ expires: result.expires, views: result.views });
}
