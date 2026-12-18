import type { SecretStore, SlugLock } from './secretStore';

export interface Env {
  SECRETS: KVNamespace;
  SECRET_STORE: DurableObjectNamespace<SecretStore>;
  SLUG_LOCK: DurableObjectNamespace<SlugLock>;
  CREATE_SECRET_LIMITER: RateLimit;
  READ_SECRET_LIMITER: RateLimit;
  META_LIMITER: RateLimit;
  CREATE_LINK_LIMITER: RateLimit;
  MAX_PAYLOAD_BYTES: string;
  MAX_TTL_SECONDS: string;
  MAX_VIEWS: string;
  // Optional. When set, new short links are checked against Google Safe Browsing.
  SAFE_BROWSING_API_KEY?: string;
}

export interface StoredSecret {
  c: string;   // base64(iv || ciphertext)
  v: number;   // remaining views (-1 = unlimited)
  e: number;   // absolute expiry (unix seconds)
}

export interface CreateRequest {
  c: string;   // base64 ciphertext
  v: number;   // max views: 1-100 or -1
  ttl: number; // seconds: 300-604800
}

export interface StoredLink {
  u: string;   // target URL
  t: number;   // created at (unix seconds)
  c: number;   // click count
  k?: string;  // SHA-256 (hex) of the stats token; absent on links created before tokens existed
}

export interface CreateLinkRequest {
  url: string;       // target URL (required, must be http/https)
  slug?: string;     // custom slug (optional, 3-32 chars, alphanumeric + hyphens)
}
