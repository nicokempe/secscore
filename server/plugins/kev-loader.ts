import { useLogger } from '~/composables/useLogger';
import { mkdir } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import type { H3Event } from 'h3';
import { defineNitroPlugin } from 'nitropack/runtime';
import kevFallback from '~~/server/data/kev.json';
import {
  KEV_COMPACT_PATH,
  KEV_FEED_URL,
  KEV_FETCH_TIMEOUT_MS,
  USER_AGENT,
} from '~~/server/lib/constants';
import {
  buildCompactFromFull,
  getKevMetaMap,
  getKevSet,
  getRuntimeMetadata,
  hydrateRuntime,
  loadCompactFromDisk,
  saveCompactToDisk,
} from '~~/server/lib/kev-index';
import type { KevCompactFile, KevMetaValue, KevRefreshResult, KevRuntimeMetadata, KevStatus } from '~/types/kev.types';
import type { Logger } from '~/types/logger.types';

// Cloudflare Workers' filesystem is request-scoped, so cache the catalog in memory there.
const kevCacheFilePath: string | null = globalThis.navigator?.userAgent === 'Cloudflare-Workers'
  ? null
  : resolve(process.cwd(), KEV_COMPACT_PATH);
let kevBootstrapPromise: Promise<void> | null = null;
let kevRefreshPromise: Promise<KevRefreshResult> | null = null;
let hasTriggeredInitialRefresh: boolean = false;

/**
 * Bootstraps the in-memory KEV runtime from cache/fallback sources.
 */
async function bootstrapKevRuntime(): Promise<void> {
  await ensureKevCacheDirectory();
  await hydrateKevFromLocalSources();
}

/**
 * Defers the first KEV refresh until the initial request to avoid wasted work in cold starts.
 */
function scheduleInitialRefresh(event: H3Event): void {
  if (hasTriggeredInitialRefresh) {
    return;
  }
  hasTriggeredInitialRefresh = true;
  event.waitUntil(refreshKevFromRemote());
}

/**
 * Creates the on-disk directory used to persist the compact KEV cache file.
 */
async function ensureKevCacheDirectory(): Promise<void> {
  if (!kevCacheFilePath) {
    return;
  }
  try {
    await mkdir(dirname(kevCacheFilePath), { recursive: true });
  }
  catch (error) {
    const logger: Logger = useLogger();
    const errorMessage: string = error instanceof Error ? error.message : String(error);
    logger.warn('kev.cache_dir_failed', {
      error: errorMessage,
    });
  }
}

/**
 * Persists the local cache when the deployment exposes a writable filesystem.
 */
async function persistKevCache(compact: KevCompactFile): Promise<void> {
  if (!kevCacheFilePath) {
    return;
  }
  try {
    await saveCompactToDisk(kevCacheFilePath, compact);
  }
  catch (error) {
    const errorMessage = error instanceof Error ? error.message : String(error);
    useLogger().warn('kev.cache_write_failed', { error: errorMessage });
  }
}

/**
 * Hydrates the runtime cache from disk or the snapshot bundled with the server.
 */
async function hydrateKevFromLocalSources(): Promise<void> {
  const cachedCompactFile = kevCacheFilePath ? loadCompactFromDisk(kevCacheFilePath) : null;
  const compact = cachedCompactFile ?? buildCompactFromFull(kevFallback);
  hydrateRuntime(compact);
  if (!cachedCompactFile) {
    await persistKevCache(compact);
  }
  useLogger().info('kev.bootstrap', {
    source: cachedCompactFile ? 'cache' : 'fallback',
    count: compact.items.length,
    updatedAt: compact.updatedAt,
  });
}

/**
 * Builds request headers for the KEV feed, including conditional request metadata.
 */
function buildKevRequestHeaders(): Headers {
  const headers: Headers = new Headers({
    'User-Agent': USER_AGENT,
    'Accept': 'application/json',
  });
  const metadata: KevRuntimeMetadata = getRuntimeMetadata();
  if (metadata.etag) {
    headers.set('If-None-Match', metadata.etag);
  }
  if (metadata.lastModified) {
    headers.set('If-Modified-Since', metadata.lastModified);
  }
  return headers;
}

/**
 * Merges caching headers from an upstream response into the compact KEV file structure.
 */
function applyResponseHeadersToCompactFile(base: KevCompactFile, response: Response): KevCompactFile {
  const etag = response.headers.get('etag') ?? undefined;
  const lastModified = response.headers.get('last-modified') ?? undefined;
  return {
    ...base,
    etag,
    lastModified,
  };
}

/**
 * Determines whether a CVE identifier is currently listed in CISA KEV.
 */
export function isInKev(cveId: string): boolean {
  return getKevSet().has(cveId);
}

/**
 * Retrieves cached metadata for a specific KEV entry, if available.
 */
export function getKevMeta(cveId: string): KevMetaValue | undefined {
  return getKevMetaMap().get(cveId);
}

/**
 * Provides dataset-wide KEV status information for response headers or diagnostics.
 */
export function getKevStatus(): KevStatus {
  const metadata: KevRuntimeMetadata = getRuntimeMetadata();
  return {
    catalogVersion: metadata.catalogVersion,
    count: getKevSet().size,
    updatedAt: metadata.updatedAt,
    etag: metadata.etag,
    lastModified: metadata.lastModified,
  };
}

/**
 * Ensures KEV data has been hydrated before responding to a request.
 */
export async function ensureKevInitialized(): Promise<void> {
  if (!kevBootstrapPromise) {
    kevBootstrapPromise = bootstrapKevRuntime().catch((error): void => {
      kevBootstrapPromise = null;
      throw error;
    });
  }
  await kevBootstrapPromise;
}

/**
 * Fetches the latest KEV dataset, updating caches and persisting to disk.
 */
async function performKevRefresh(): Promise<KevRefreshResult> {
  const logger: Logger = useLogger();
  try {
    const kevResponse = await fetch(KEV_FEED_URL, {
      headers: buildKevRequestHeaders(),
      signal: AbortSignal.timeout(KEV_FETCH_TIMEOUT_MS),
    });
    if (kevResponse.status === 304) {
      const runtimeMetadata: KevRuntimeMetadata = getRuntimeMetadata();
      logger.info('kev.refresh', {
        changed: false,
        status: kevResponse.status,
        count: getKevSet().size,
      });
      const updatedAt: string = runtimeMetadata.updatedAt ?? new Date().toISOString();
      return { changed: false, count: getKevSet().size, updatedAt };
    }
    if (!kevResponse.ok) {
      throw new Error(`Unexpected response: ${kevResponse.status}`);
    }
    const kevPayload = (await kevResponse.json()) as unknown;
    const updatedCompactFile = applyResponseHeadersToCompactFile(buildCompactFromFull(kevPayload), kevResponse);
    hydrateRuntime(updatedCompactFile);
    await persistKevCache(updatedCompactFile);
    logger.info('kev.refresh', {
      changed: true,
      status: kevResponse.status,
      count: updatedCompactFile.items.length,
      updatedAt: updatedCompactFile.updatedAt,
    });
    return { changed: true, count: updatedCompactFile.items.length, updatedAt: updatedCompactFile.updatedAt };
  }
  catch (error) {
    const errorMessage: string = error instanceof Error ? error.message : String(error);
    logger.warn('kev.refresh_failed', {
      error: errorMessage,
    });
    const runtimeMetadata: KevRuntimeMetadata = getRuntimeMetadata();
    const updatedAt: string = runtimeMetadata.updatedAt ?? new Date().toISOString();
    return { changed: false, count: getKevSet().size, updatedAt };
  }
}

/** Shares an in-flight KEV refresh between requests and scheduled tasks. */
export function refreshKevFromRemote(): Promise<KevRefreshResult> {
  kevRefreshPromise ??= performKevRefresh().finally(() => {
    kevRefreshPromise = null;
  });
  return kevRefreshPromise;
}

export default defineNitroPlugin((nitroApp): void => {
  nitroApp.hooks.hook('request', async (event): Promise<void> => {
    try {
      await ensureKevInitialized();
      scheduleInitialRefresh(event);
    }
    catch (error) {
      const logger: Logger = useLogger();
      const errorMessage: string = error instanceof Error ? error.message : String(error);
      logger.warn('kev.bootstrap_failed', {
        error: errorMessage,
      });
    }
  });
});
