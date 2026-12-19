import type { Env, CreateRequest, StoredSecret } from '../types';
import { generateId } from '../crypto';
import { jsonError, jsonOk, isRateLimited } from '../security';
import { secretStub } from '../kv';

export async function handleCreate(request: Request, env: Env): Promise<Response> {
  if (await isRateLimited(env.CREATE_SECRET_LIMITER, request)) {
    return jsonError('rate_limited', 429);
  }

  let body: CreateRequest;
  try {
    body = await request.json();
  } catch {
    return jsonError('invalid_json', 400);
  }

  const maxPayload = parseInt(env.MAX_PAYLOAD_BYTES);
  const maxTtl = parseInt(env.MAX_TTL_SECONDS);
  const maxViews = parseInt(env.MAX_VIEWS);

  if (!body || !body.c || typeof body.c !== 'string' || body.c.length > maxPayload) {
    return jsonError('invalid_ciphertext', 400);
  }

  if (!Number.isInteger(body.v) || (body.v !== -1 && (body.v < 1 || body.v > maxViews))) {
    return jsonError('invalid_views', 400);
  }

  if (!Number.isInteger(body.ttl) || body.ttl < 300 || body.ttl > maxTtl) {
    return jsonError('invalid_ttl', 400);
  }

  const id = generateId();
  const expiresAt = Math.floor(Date.now() / 1000) + body.ttl;

  const stored: StoredSecret = {
    c: body.c,
    v: body.v,
    e: expiresAt,
  };

  await secretStub(id, env).create(stored);

  return jsonOk({ id, expires: expiresAt }, 201);
}
