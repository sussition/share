import { sha256Base64 } from './crypto';

const BASE_HEADERS: Record<string, string> = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
  'Cross-Origin-Opener-Policy': 'same-origin',
};

// JSON responses never render, so they get the tightest policy.
const JSON_CSP = "default-src 'none'; frame-ancestors 'none'";

function htmlCsp(scriptHash: string): string {
  return [
    "default-src 'none'",
    // Only the page's own inline <script>, pinned by hash. Inline event
    // handlers and injected scripts are blocked.
    `script-src '${scriptHash}'`,
    // Inline style attributes are still used by the markup.
    "style-src 'unsafe-inline'",
    "font-src 'self'",
    "connect-src 'self'",
    'img-src https://sussition.com data:',
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'",
  ].join('; ');
}

export function securityHeaders(): Record<string, string> {
  return { ...BASE_HEADERS, 'Content-Type': 'application/json', 'Content-Security-Policy': JSON_CSP };
}

let scriptHashPromise: Promise<string> | undefined;

/** CSP source for the single inline <script> in app.html, computed once per isolate. */
export function inlineScriptHash(html: string): Promise<string> {
  if (!scriptHashPromise) {
    const match = html.match(/<script>([\s\S]*?)<\/script>/);
    if (!match) throw new Error('app.html has no inline <script>');
    scriptHashPromise = sha256Base64(match[1]).then(h => `sha256-${h}`);
  }
  return scriptHashPromise;
}

export async function htmlHeaders(html: string): Promise<Record<string, string>> {
  return {
    ...BASE_HEADERS,
    'Content-Type': 'text/html; charset=utf-8',
    'Content-Security-Policy': htmlCsp(await inlineScriptHash(html)),
    'CF-No-Insights': '1',
  };
}

export function jsonError(error: string, status: number): Response {
  return new Response(JSON.stringify({ error }), { status, headers: securityHeaders() });
}

export function jsonOk(body: object, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: securityHeaders() });
}

/** True if the caller is over the limit. Uses the Workers Rate Limiting binding, keyed by client IP. */
export async function isRateLimited(limiter: RateLimit, request: Request): Promise<boolean> {
  const ip = request.headers.get('cf-connecting-ip') || 'unknown';
  const { success } = await limiter.limit({ key: ip });
  return !success;
}
