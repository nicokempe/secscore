import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { hydrateRuntime, saveCompactToDisk } from '../../server/lib/kev-index';
import { getKevStatus, isInKev, refreshKevFromRemote } from '../../server/plugins/kev-loader';

vi.mock('nitropack/runtime', () => ({ defineNitroPlugin: (plugin: unknown) => plugin }));
vi.mock('~/composables/useLogger', () => ({ useLogger: () => ({ info: vi.fn(), warn: vi.fn() }) }));
vi.mock('node:fs/promises', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:fs/promises')>();
  return { ...actual, mkdir: vi.fn() };
});
vi.mock('../../server/lib/kev-index', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../server/lib/kev-index')>();
  return { ...actual, loadCompactFromDisk: vi.fn(), saveCompactToDisk: vi.fn() };
});

const previousCveId = 'CVE-2025-12345';
const latestCveId = 'CVE-2025-67890';
const previousRelease = '2025-09-10T12:34:56.789Z';
const latestRelease = '2025-09-20T12:34:56.789Z';
const fetchCatalog = vi.fn<typeof fetch>();

beforeEach(() => {
  fetchCatalog.mockReset();
  vi.mocked(saveCompactToDisk).mockReset();
  vi.stubGlobal('fetch', fetchCatalog);
  hydrateRuntime({ updatedAt: previousRelease, etag: 'previous', items: [{ cveId: previousCveId }] });
});

afterEach(() => vi.unstubAllGlobals());

describe('KEV refresh', () => {
  it('updates memory on a read-only deployment and shares the refresh across concurrent callers', async () => {
    fetchCatalog.mockResolvedValue(Response.json({
      catalogVersion: '2025.09.20',
      dateReleased: latestRelease,
      vulnerabilities: [{ cveID: latestCveId }],
    }, { headers: { etag: 'latest' } }));
    vi.mocked(saveCompactToDisk).mockRejectedValueOnce(new Error('Read-only file system'));

    const results = await Promise.all([refreshKevFromRemote(), refreshKevFromRemote()]);

    expect(results).toEqual([
      { changed: true, count: 1, updatedAt: latestRelease },
      { changed: true, count: 1, updatedAt: latestRelease },
    ]);
    expect(fetchCatalog).toHaveBeenCalledTimes(1);
    expect(vi.mocked(saveCompactToDisk)).toHaveBeenCalledTimes(1);
    expect(getKevStatus()).toMatchObject({ catalogVersion: '2025.09.20', etag: 'latest', updatedAt: latestRelease });
    expect(isInKev(latestCveId)).toBe(true);
  });

  it('keeps the previous catalog when the provider returns no valid entries', async () => {
    fetchCatalog.mockResolvedValue(Response.json({ vulnerabilities: [] }));

    await expect(refreshKevFromRemote()).resolves.toEqual({ changed: false, count: 1, updatedAt: previousRelease });
    expect(saveCompactToDisk).not.toHaveBeenCalled();
    expect(isInKev(previousCveId)).toBe(true);
  });

  it('hydrates and refreshes the catalog without accessing the filesystem on Cloudflare Workers', async () => {
    vi.stubGlobal('navigator', { userAgent: 'Cloudflare-Workers' });
    vi.resetModules();
    const [loader, kevIndex, filesystem] = await Promise.all([
      import('../../server/plugins/kev-loader'),
      import('../../server/lib/kev-index'),
      import('node:fs/promises'),
    ]);

    await loader.ensureKevInitialized();
    expect(loader.getKevStatus().count).toBeGreaterThan(0);

    fetchCatalog.mockResolvedValue(Response.json({ dateReleased: latestRelease, vulnerabilities: [{ cveID: latestCveId }] }));
    await expect(loader.refreshKevFromRemote()).resolves.toEqual({ changed: true, count: 1, updatedAt: latestRelease });
    expect(loader.isInKev(latestCveId)).toBe(true);
    expect(filesystem.mkdir).not.toHaveBeenCalled();
    expect(kevIndex.loadCompactFromDisk).not.toHaveBeenCalled();
    expect(kevIndex.saveCompactToDisk).not.toHaveBeenCalled();
  });
});
