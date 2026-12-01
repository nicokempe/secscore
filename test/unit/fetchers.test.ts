import { $fetch } from 'ofetch';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fetchNvdMetadata, fetchEpss, fetchOsv } from '../../server/lib/fetchers';

vi.mock('ofetch', () => ({ $fetch: vi.fn() }));
vi.mock('~/composables/useLogger', () => ({ useLogger: () => ({ warn: vi.fn() }) }));

const cveId = 'CVE-2025-12345';
const linuxCpe = 'cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*';
const applicationCpe = 'cpe:2.3:a:example:application:*:*:*:*:*:*:*:*';
const platformCpe = 'cpe:2.3:o:microsoft:windows_11:*:*:*:*:*:*:*:*';
const upstreamFetch = vi.mocked($fetch);

beforeEach(() => {
  upstreamFetch.mockReset();
});

describe('fetchNvdMetadata', () => {
  it('uses the requested CVE and extracts deduplicated vulnerable CPEs from all configurations', async () => {
    upstreamFetch.mockResolvedValue({
      vulnerabilities: [
        { cve: { id: 'CVE-2025-67890' } },
        {
          cve: {
            id: cveId,
            published: '2025-09-10T12:34:56.789',
            configurations: [
              {
                nodes: [
                  { cpeMatch: [{ vulnerable: true, criteria: linuxCpe }] },
                  { cpeMatch: [{ vulnerable: false, criteria: platformCpe }] },
                ],
              },
              {
                nodes: [{
                  cpeMatch: [
                    { vulnerable: true, criteria: linuxCpe },
                    { vulnerable: true, criteria: applicationCpe },
                  ],
                }],
              },
            ],
          },
        },
      ],
    });

    await expect(fetchNvdMetadata(cveId)).resolves.toMatchObject({
      cveId,
      publishedDate: '2025-09-10T12:34:56.789Z',
      cpe: [linuxCpe, applicationCpe],
    });
  });

  it('keeps CVEs with no NVD analysis available', async () => {
    upstreamFetch.mockResolvedValue({ vulnerabilities: [{ cve: { id: cveId } }] });

    await expect(fetchNvdMetadata(cveId)).resolves.toMatchObject({ cveId, cvssBase: null, cpe: [] });
  });

  it('returns 404 for an empty NVD result', async () => {
    upstreamFetch.mockResolvedValue({ vulnerabilities: [] });

    await expect(fetchNvdMetadata(cveId)).rejects.toMatchObject({ statusCode: 404 });
  });

  it('returns 502 for an unexpected NVD response or outage', async () => {
    upstreamFetch.mockResolvedValueOnce({ vulnerabilities: [{ cve: { id: 'CVE-2025-67890' } }] });
    upstreamFetch.mockResolvedValueOnce({});
    upstreamFetch.mockRejectedValueOnce({ statusCode: 403, message: 'Upstream unavailable' });

    await expect(fetchNvdMetadata(cveId)).rejects.toMatchObject({ statusCode: 502 });
    await expect(fetchNvdMetadata(cveId)).rejects.toMatchObject({ statusCode: 502 });
    await expect(fetchNvdMetadata(cveId)).rejects.toMatchObject({ statusCode: 502 });
    expect(upstreamFetch).toHaveBeenCalledTimes(3);
  });
});

describe('optional enrichment sources', () => {
  it('returns null for EPSS values outside the probability range', async () => {
    upstreamFetch.mockResolvedValue({ data: [{ cve: cveId, epss: '1.05', percentile: '0.5' }] });

    await expect(fetchEpss(cveId)).resolves.toBeNull();
  });

  it('returns null for an OSV miss without retrying a 404', async () => {
    upstreamFetch.mockRejectedValue({ statusCode: 404, message: 'Not found' });

    await expect(fetchOsv(cveId)).resolves.toBeNull();
    expect(upstreamFetch).toHaveBeenCalledTimes(1);
  });
});
