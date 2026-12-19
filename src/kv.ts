import type { Env, StoredLink } from './types';

export const LINK_PREFIX = 'link:';

export type LinkResult =
  | { ok: true; stored: StoredLink; key: string }
  | { ok: false; status: 404 };

export async function getLink(slug: string, env: Env): Promise<LinkResult> {
  const key = `${LINK_PREFIX}${slug}`;
  const raw = await env.SECRETS.get(key);
  if (!raw) return { ok: false, status: 404 };

  const stored: StoredLink = JSON.parse(raw);
  return { ok: true, stored, key };
}

export function secretStub(id: string, env: Env) {
  return env.SECRET_STORE.get(env.SECRET_STORE.idFromName(id));
}
