import os from 'os';
import packageInfo from '../../package.json';
import { getKevStatus } from '~~/server/plugins/kev-loader';

/** Reads process CPU times when the deployment runtime exposes them. */
function readCpuTimes(): { user_time: string | null, system_time: string | null } {
  try {
    const usage = process.cpuUsage();
    return {
      user_time: `${(usage.user / 1000).toFixed(2)} ms`,
      system_time: `${(usage.system / 1000).toFixed(2)} ms`,
    };
  }
  catch {
    return { user_time: null, system_time: null };
  }
}

/**
 * GET /api/health
 *
 * Provides a basic health check with runtime metrics like uptime,
 * memory and cpu usage. Useful for load balancers and monitoring
 * tools to verify that the server is responsive.
 *
 * @returns { status: number, version: string, health: object }
 */
export default defineEventHandler(async () => {
  const requestStartTime: number = Date.now();

  // Gather system information
  const uptime: number = process.uptime();
  const hasUptime = uptime > 0;
  const currentTimestamp: string = new Date().toISOString();
  const resolvedTimezone: string = Intl.DateTimeFormat().resolvedOptions().timeZone;
  const memoryUsage = process.memoryUsage();
  const totalMemory = os.totalmem();
  const freeMemory = os.freemem();
  const freeMemoryPercentage = totalMemory > 0 ? (freeMemory / totalMemory) * 100 : null;
  const nodeVersion: string = process.version;

  // Define thresholds for health conditions
  const healthThresholds = {
    min_uptime: 300, // Minimum 5 minutes (in seconds)
    min_free_memory_percentage: 15, // Minimum 15% free memory
  };

  // Check for health conditions
  const healthIssueFlags = {
    low_memory: freeMemoryPercentage !== null && freeMemoryPercentage < healthThresholds.min_free_memory_percentage,
    short_uptime: hasUptime && uptime < healthThresholds.min_uptime,
  };

  // Determine health status based on conditions
  const isHealthy: boolean = !healthIssueFlags.low_memory && !healthIssueFlags.short_uptime;
  const healthStatus: 'healthy' | 'unhealthy' = isHealthy ? 'healthy' : 'unhealthy';

  // Uptime breakdown for readability
  const uptimeDays: number = Math.floor(uptime / 86400);
  const uptimeHours: number = Math.floor((uptime % 86400) / 3600);
  const uptimeMinutes: number = Math.floor((uptime % 3600) / 60);
  const uptimeSeconds: number = Math.floor(uptime % 60);

  // Measure response time
  const responseDuration: string = `${Date.now() - requestStartTime} ms`;

  const kevStatus = getKevStatus();

  // Structured response
  return {
    status: 200,
    version: packageInfo.version,
    health: {
      status: healthStatus,
      issues: healthIssueFlags,
      thresholds: healthThresholds,
    },
    time: {
      current_time: currentTimestamp,
      timezone: resolvedTimezone,
      uptime: hasUptime
        ? {
          days: uptimeDays,
          hours: uptimeHours,
          minutes: uptimeMinutes,
          seconds: uptimeSeconds,
        }
        : null,
    },
    memory: {
      total: totalMemory > 0 ? `${(totalMemory / 1024 / 1024).toFixed(2)} MB` : null,
      free: totalMemory > 0 ? `${(freeMemory / 1024 / 1024).toFixed(2)} MB` : null,
      free_percentage: freeMemoryPercentage !== null ? `${freeMemoryPercentage.toFixed(2)}%` : null,
      rss: `${(memoryUsage.rss / 1024 / 1024).toFixed(2)} MB`,
      heap: {
        total: `${(memoryUsage.heapTotal / 1024 / 1024).toFixed(2)} MB`,
        used: `${(memoryUsage.heapUsed / 1024 / 1024).toFixed(2)} MB`,
      },
      external: `${(memoryUsage.external / 1024 / 1024).toFixed(2)} MB`,
      array_buffers: `${(memoryUsage.arrayBuffers / 1024 / 1024).toFixed(2)} MB`,
    },
    cpu: {
      count: os.cpus().length,
      ...readCpuTimes(),
    },
    system: {
      hostname: os.hostname(),
      platform: os.platform(),
      node_version: nodeVersion,
      architecture: os.arch(),
      release: os.release(),
      type: os.type(),
    },
    datasets: {
      kev: {
        catalogVersion: kevStatus.catalogVersion ?? null,
        lastUpdated: kevStatus.updatedAt ?? null,
        count: kevStatus.count,
      },
    },
    kevIndexLoaded: kevStatus.count > 0,
    kevCount: kevStatus.count,
    kevUpdatedAt: kevStatus.updatedAt ?? null,
    response_time: responseDuration,
  };
});

defineRouteMeta({
  openAPI: {
    operationId: 'getHealth',
    tags: ['Application'],
    summary: 'Application health check',
    description:
      'Returns runtime and system metrics for liveness/monitoring. Useful for load balancers and probes to verify the server responds in time.',
    responses: {
      200: {
        description: 'Health information collected successfully.',
        content: {
          'application/json': {
            schema: {
              type: 'object',
              properties: {
                status: { type: 'number', example: 200 },
                version: { type: 'string', description: 'Application version (from package.json)' },
                health: {
                  type: 'object',
                  properties: {
                    status: { type: 'string', enum: ['healthy', 'unhealthy'] },
                    issues: {
                      type: 'object',
                      properties: {
                        low_memory: { type: 'boolean' },
                        short_uptime: { type: 'boolean' },
                      },
                    },
                    thresholds: {
                      type: 'object',
                      properties: {
                        min_uptime: { type: 'number', description: 'Seconds' },
                        min_free_memory_percentage: { type: 'number', description: 'Percent' },
                      },
                    },
                  },
                  required: ['status', 'issues', 'thresholds'],
                },
                time: {
                  type: 'object',
                  properties: {
                    current_time: { type: 'string', format: 'date-time' },
                    timezone: { type: 'string' },
                    uptime: {
                      type: 'object',
                      nullable: true,
                      properties: {
                        days: { type: 'number' },
                        hours: { type: 'number' },
                        minutes: { type: 'number' },
                        seconds: { type: 'number' },
                      },
                    },
                  },
                },
                memory: {
                  type: 'object',
                  properties: {
                    total: { type: 'string', nullable: true, description: 'e.g. "16384.00 MB"' },
                    free: { type: 'string', nullable: true },
                    free_percentage: { type: 'string', nullable: true, example: '42.37%' },
                    rss: { type: 'string' },
                    heap: {
                      type: 'object',
                      properties: {
                        total: { type: 'string' },
                        used: { type: 'string' },
                      },
                    },
                    external: { type: 'string' },
                    array_buffers: { type: 'string' },
                  },
                },
                cpu: {
                  type: 'object',
                  properties: {
                    count: { type: 'number' },
                    user_time: { type: 'string', nullable: true, example: '123.45 ms' },
                    system_time: { type: 'string', nullable: true, example: '67.89 ms' },
                  },
                },
                system: {
                  type: 'object',
                  properties: {
                    hostname: { type: 'string' },
                    platform: { type: 'string' },
                    node_version: { type: 'string' },
                    architecture: { type: 'string' },
                    release: { type: 'string' },
                    type: { type: 'string' },
                  },
                },
                datasets: {
                  type: 'object',
                  properties: {
                    kev: {
                      type: 'object',
                      properties: {
                        catalogVersion: { type: 'string', nullable: true },
                        lastUpdated: { type: 'string', format: 'date-time', nullable: true },
                        count: { type: 'number', minimum: 0 },
                      },
                    },
                  },
                },
                kevIndexLoaded: { type: 'boolean' },
                kevCount: { type: 'number', minimum: 0 },
                kevUpdatedAt: { type: 'string', format: 'date-time', nullable: true },
                response_time: { type: 'string', example: '4 ms' },
              },
              required: [
                'status',
                'version',
                'health',
                'time',
                'memory',
                'cpu',
                'system',
                'datasets',
                'kevIndexLoaded',
                'kevCount',
                'kevUpdatedAt',
                'response_time',
              ],
            },
            examples: {
              example: {
                summary: 'Typical healthy response',
                value: {
                  status: 200,
                  version: '2025.9.1',
                  health: {
                    status: 'healthy',
                    issues: { low_memory: false, short_uptime: false },
                    thresholds: { min_uptime: 300, min_free_memory_percentage: 15 },
                  },
                  time: {
                    current_time: '2025-02-09T09:26:10.570Z',
                    timezone: 'Europe/Berlin',
                    uptime: { days: 1, hours: 2, minutes: 30, seconds: 5 },
                  },
                  memory: {
                    total: '16384.00 MB',
                    free: '9216.00 MB',
                    free_percentage: '56.25%',
                    rss: '200.50 MB',
                    heap: { total: '150.00 MB', used: '90.00 MB' },
                    external: '10.00 MB',
                    array_buffers: '5.00 MB',
                  },
                  cpu: { count: 8, user_time: '250.00 ms', system_time: '120.00 ms' },
                  system: {
                    hostname: 'svc-01',
                    platform: 'linux',
                    node_version: 'v20.11.1',
                    architecture: 'x64',
                    release: '5.15.0-102',
                    type: 'Linux',
                  },
                  datasets: {
                    kev: {
                      catalogVersion: '2025.09.25',
                      lastUpdated: '2025-09-25T16:17:38.044Z',
                      count: 1250,
                    },
                  },
                  kevIndexLoaded: true,
                  kevCount: 1250,
                  kevUpdatedAt: '2025-09-25T16:17:38.0447Z',
                  response_time: '3 ms',
                },
              },
            },
          },
        },
      },
      500: { description: 'Unexpected server error while collecting health metrics.' },
    },
  },
});
