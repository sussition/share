import type { Env, CreateLinkRequest, StoredLink } from '../types';
import { generateId, generateSlug, sha256Hex } from '../crypto';
import { jsonError, jsonOk, isRateLimited } from '../security';
import { LINK_PREFIX } from '../kv';

const SLUG_RE = /^[a-zA-Z0-9][a-zA-Z0-9-]*[a-zA-Z0-9]$/;
const RESERVED = new Set(['api', 'link', 's', 'health']);
const MAX_URL_LENGTH = 2048;
const IPV4_RE = /^\d{1,3}(\.\d{1,3}){3}$/;
const LOCAL_SUFFIXES = ['.localhost', '.local', '.internal', '.home.arpa', '.lan'];

type UrlCheck = { ok: true; url: URL } | { ok: false; error: 'invalid_url' | 'url_not_allowed' };

/**
 * Only public http(s) URLs on a real hostname. Embedded credentials
 * (https://paypal.com@evil.example) are a phishing trick, IP literals and
 * local names have no legitimate use behind a public shortener, and pointing
 * a short link back at this service would allow redirect chains and loops.
 */
export function checkTargetUrl(raw: unknown, ownHost: string): UrlCheck {
  if (!raw || typeof raw !== 'string' || raw.length > MAX_URL_LENGTH) {
    return { ok: false, error: 'invalid_url' };
  }

  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return { ok: false, error: 'invalid_url' };
  }

  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return { ok: false, error: 'invalid_url' };
  }

  const host = url.hostname.toLowerCase().replace(/\.$/, '');
  const blocked =
    url.username !== '' ||
    url.password !== '' ||
    host === ownHost.toLowerCase() ||
    host.startsWith('[') ||
    IPV4_RE.test(host) ||
    !host.includes('.') ||
    LOCAL_SUFFIXES.some(s => host.endsWith(s));

  return blocked ? { ok: false, error: 'url_not_allowed' } : { ok: true, url };
}

/**
 * Google Safe Browsing lookup, used only when SAFE_BROWSING_API_KEY is set.
 * Fails open: if the API is down or errors, the link is still created.
 */
async function isFlaggedBySafeBrowsing(url: string, apiKey: string): Promise<boolean> {
  try {
    const res = await fetch(
      `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(apiKey)}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          client: { clientId: 'share-sussition', clientVersion: '1.0.0' },
          threatInfo: {
            threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
            platformTypes: ['ANY_PLATFORM'],
            threatEntryTypes: ['URL'],
            threatEntries: [{ url }],
          },
        }),
      },
    );
    if (!res.ok) {
      console.error('safe_browsing_error', res.status);
      return false;
    }
    const data = await res.json<{ matches?: unknown[] }>();
    return Array.isArray(data.matches) && data.matches.length > 0;
  } catch (err) {
    console.error('safe_browsing_error', err);
    return false;
  }
}

/** Atomically reserve a slug. False if it already exists or someone else just claimed it. */
async function claimSlug(slug: string, env: Env): Promise<boolean> {
  // Links created before the slug lock existed are only in KV.
  if (await env.SECRETS.get(`${LINK_PREFIX}${slug}`)) return false;
  return env.SLUG_LOCK.get(env.SLUG_LOCK.idFromName(slug)).claim();
}

export async function handleCreateLink(request: Request, env: Env): Promise<Response> {
  if (await isRateLimited(env.CREATE_LINK_LIMITER, request)) {
    return jsonError('rate_limited', 429);
  }

  let body: CreateLinkRequest;
  try {
    body = await request.json();
  } catch {
    return jsonError('invalid_json', 400);
  }
  if (!body || typeof body !== 'object') {
    return jsonError('invalid_json', 400);
  }

  const requestUrl = new URL(request.url);
  const check = checkTargetUrl(body.url, requestUrl.hostname);
  if (!check.ok) {
    return jsonError(check.error, 400);
  }

  if (body.slug !== undefined && body.slug !== '') {
    const slug = body.slug;
    if (typeof slug !== 'string' || slug.length < 3 || slug.length > 32 || !SLUG_RE.test(slug)) {
      return jsonError('invalid_slug', 400);
    }
    if (RESERVED.has(slug.toLowerCase())) {
      return jsonError('invalid_slug', 400);
    }
  }

  if (env.SAFE_BROWSING_API_KEY && (await isFlaggedBySafeBrowsing(check.url.href, env.SAFE_BROWSING_API_KEY))) {
    return jsonError('url_not_allowed', 400);
  }

  let slug: string | undefined;
  if (body.slug) {
    if (!(await claimSlug(body.slug, env))) {
      return jsonError('slug_taken', 409);
    }
    slug = body.slug;
  } else {
    for (let i = 0; i < 5 && !slug; i++) {
      const candidate = generateSlug();
      if (await claimSlug(candidate, env)) slug = candidate;
    }
    if (!slug) {
      return jsonError('slug_generation_failed', 503);
    }
  }

  // Lets the creator read click stats via GET /api/links/:slug. Only its hash is stored.
  const statsToken = generateId();

  const stored: StoredLink = {
    u: body.url,
    t: Math.floor(Date.now() / 1000),
    c: 0,
    k: await sha256Hex(statsToken),
  };

  await env.SECRETS.put(`${LINK_PREFIX}${slug}`, JSON.stringify(stored));

  return jsonOk(
    { slug, short_url: `${requestUrl.origin}/link/${slug}`, stats_token: statsToken },
    201,
  );
}
