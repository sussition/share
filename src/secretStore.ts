import { DurableObject } from 'cloudflare:workers';
import type { Env, StoredSecret } from './types';

/**
 * One Durable Object instance per secret id. A Durable Object handles one
 * request at a time, so a view is counted exactly once: two simultaneous
 * reads of a 1-view secret can no longer both get the ciphertext.
 */

const KEY = 'secret';

// Left behind after the last view is used up. It stops the legacy KV import
// below from bringing back a consumed secret while KV still serves a stale
// copy. The alarm deletes it at the original expiry time.
type Tombstone = { gone: true; e: number };
type State = StoredSecret | Tombstone;

type Miss = { ok: false; status: 404 | 410 };

export type PeekResult = { ok: true; expires: number; views: number } | Miss;
export type ConsumeResult = { ok: true; c: string; remaining: number } | Miss;

// Secrets created before the Durable Object migration live in KV under this
// prefix. Remove LEGACY_KV_PREFIX and importLegacy() once MAX_TTL_SECONDS
// (7 days) has passed since this shipped: every legacy secret has expired by then.
const LEGACY_KV_PREFIX = 'secret:';

export class SecretStore extends DurableObject<Env> {
  async create(stored: StoredSecret): Promise<void> {
    await this.ctx.storage.put(KEY, stored);
    await this.ctx.storage.setAlarm(stored.e * 1000);
  }

  async peek(id: string): Promise<PeekResult> {
    return this.ctx.blockConcurrencyWhile(async () => {
      const found = await this.load(id);
      if (!found.ok) return found;
      return { ok: true, expires: found.stored.e, views: found.stored.v };
    });
  }

  async consume(id: string): Promise<ConsumeResult> {
    // blockConcurrencyWhile also covers the KV read in importLegacy, which
    // storage input gates alone would not.
    return this.ctx.blockConcurrencyWhile(async () => {
      const found = await this.load(id);
      if (!found.ok) return found;
      const { stored } = found;

      if (stored.v === -1) {
        return { ok: true, c: stored.c, remaining: -1 };
      }

      const remaining = stored.v - 1;
      if (remaining <= 0) {
        const tombstone: Tombstone = { gone: true, e: stored.e };
        await this.ctx.storage.put(KEY, tombstone);
        return { ok: true, c: stored.c, remaining: 0 };
      }

      await this.ctx.storage.put(KEY, { ...stored, v: remaining });
      return { ok: true, c: stored.c, remaining };
    });
  }

  async alarm(): Promise<void> {
    await this.ctx.storage.deleteAll();
  }

  private async load(id: string): Promise<{ ok: true; stored: StoredSecret } | Miss> {
    const state = (await this.ctx.storage.get<State>(KEY)) ?? (await this.importLegacy(id));
    if (!state || 'gone' in state) return { ok: false, status: 404 };

    if (Math.floor(Date.now() / 1000) >= state.e) {
      await this.ctx.storage.deleteAll();
      return { ok: false, status: 410 };
    }

    return { ok: true, stored: state };
  }

  private async importLegacy(id: string): Promise<StoredSecret | undefined> {
    const key = `${LEGACY_KV_PREFIX}${id}`;
    const raw = await this.env.SECRETS.get(key);
    if (!raw) return undefined;

    const stored: StoredSecret = JSON.parse(raw);
    await this.ctx.storage.put(KEY, stored);
    await this.ctx.storage.setAlarm(stored.e * 1000);
    await this.env.SECRETS.delete(key);
    return stored;
  }
}

/**
 * One instance per link slug. Claiming a slug is a single get-then-put on
 * Durable Object storage, so it is atomic. That closes the gap where two
 * requests could both pass the "is this slug free?" check.
 */
export class SlugLock extends DurableObject<Env> {
  async claim(): Promise<boolean> {
    if (await this.ctx.storage.get<boolean>('claimed')) return false;
    await this.ctx.storage.put('claimed', true);
    return true;
  }
}
