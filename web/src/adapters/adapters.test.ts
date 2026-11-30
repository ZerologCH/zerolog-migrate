import { afterEach, describe, expect, it, vi } from 'vitest';
import { OFFLINE_STORAGE_KEY, OfflineAdapter } from './OfflineAdapter';
import { RunnerApiAdapter } from './RunnerApiAdapter';
import type { CoreClient } from '../workers/coreClient';
import type { MigrationPlan, ValidationResult } from '../types/plan';

function mockPlan(): MigrationPlan {
  return {
    schema_version: '1.0.0',
    plan_id: 'plan-test-1',
    plan_digest: null,
    created_at: '2026-11-27T00:00:00Z',
    source: { provider_type: 'rvtools_import', license_status: 'unknown', capabilities: [] },
    target: {
      provider_type: 'proxmox_ve',
      storage_allowlist: [],
      storage_denylist: [],
      nodes: [],
      storages: [],
      networks: [],
    },
    backup_policy: { enabled: true, verify_after_write: true, skip_acknowledged: false },
    execution_settings: {
      mode: 'cold',
      max_parallel_global: 2,
      max_parallel_per_host: 1,
      max_parallel_per_datastore: 1,
      bandwidth_limit_mbps: null,
      storage_reserve_percent: 15,
      power_on_target: false,
      shutdown_policy: 'graceful_only',
      shutdown_timeout_seconds: 300,
      mac_policy: 'preserve',
      continue_on_independent_failure: false,
    },
    network_mappings: [],
    storage_mappings: [],
    migration_groups: [],
    vms: [],
    diagnostics: [],
  };
}

function mockValidation(): ValidationResult {
  return {
    diagnostics: [],
    capacity: {
      nodes: [],
      storages: [],
      total_selected_vms: 0,
      total_vcpus: 0,
      total_memory_bytes: 0,
      total_virtual_disk_bytes: 0,
      total_used_disk_bytes: 0,
      total_worst_case_disk_bytes: 0,
      total_overhead_bytes: 0,
      storage_reserve_percent: 15,
    },
    has_blockers: false,
    blocker_count: 0,
    warning_count: 0,
    info_count: 0,
    plan_digest: 'sha256:' + 'a'.repeat(64),
  };
}

function makeMockCore(): CoreClient {
  return {
    coreVersion: vi.fn().mockResolvedValue('0.1.0'),
    samplePlan: vi.fn().mockResolvedValue(mockPlan()),
    sampleClusterPlan: vi.fn().mockResolvedValue(mockPlan()),
    solvePlacement: vi.fn(),
    applyPlacement: vi.fn(),
    translateHa: vi.fn(),
    planCutover: vi.fn(),
    parseRvtoolsXlsx: vi.fn(),
    parseRvtoolsCsvBundle: vi.fn(),
    parseVmx: vi.fn(),
    importPlan: vi.fn().mockResolvedValue(mockPlan()),
    exportPlan: vi.fn().mockResolvedValue('{}'),
    exportInventoryCsv: vi.fn().mockResolvedValue('vm\n'),
    validatePlan: vi.fn().mockResolvedValue(mockValidation()),
    autoMapPlan: vi.fn().mockResolvedValue({ plan: mockPlan(), diagnostics: [] }),
    generateConfigs: vi.fn(),
    computeDigest: vi.fn().mockResolvedValue('sha256:' + 'a'.repeat(64)),
    dispose: vi.fn(),
  };
}

describe('OfflineAdapter privacy and opt-in local storage', () => {
  afterEach(() => {
    window.localStorage.clear();
  });

  it('keeps state strictly in-memory by default and never writes to localStorage', async () => {
    const adapter = new OfflineAdapter(makeMockCore());
    expect(adapter.getLocalSaveEnabled()).toBe(false);
    await adapter.loadSamplePlan();
    expect(window.localStorage.getItem(OFFLINE_STORAGE_KEY)).toBeNull();
  });

  it('writes only after explicit opt-in and deletes completely on clearLocalStorage', async () => {
    const adapter = new OfflineAdapter(makeMockCore());
    const { plan } = await adapter.loadSamplePlan();
    adapter.setLocalSaveEnabled(true, plan);
    expect(window.localStorage.getItem(OFFLINE_STORAGE_KEY)).not.toBeNull();
    expect(adapter.hasLocalSavedData()).toBe(true);

    adapter.clearLocalStorage();
    expect(window.localStorage.getItem(OFFLINE_STORAGE_KEY)).toBeNull();
    expect(adapter.hasLocalSavedData()).toBe(false);
    expect(adapter.getLocalSaveEnabled()).toBe(false);
  });
});

describe('RunnerApiAdapter session and CSRF security', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    window.localStorage.clear();
  });

  it('stores CSRF token in memory only and sends X-Migrate-CSRF on mutating calls', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            session_id: 'sess-1',
            csrf_token: 'csrf-secret-xyz',
            expires_at: '2026-11-27T18:00:00Z',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            skip_token: 'skip-123',
            plan_digest: 'sha256:' + 'a'.repeat(64),
            vm_stable_ids: ['vc:vm-1'],
            expires_at: '2026-11-27T16:15:00Z',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      );
    vi.stubGlobal('fetch', fetchMock);

    const api = new RunnerApiAdapter();
    await api.authenticate('bootstrap-token-value');

    expect(api.isAuthenticated()).toBe(true);
    expect(window.localStorage.length).toBe(0);

    await api.requestBackupSkipGate({
      plan_digest: 'sha256:' + 'a'.repeat(64),
      vm_stable_ids: ['vc:vm-1'],
      risk_acknowledged: true,
      reason: 'Externes Backup geprueft',
    });

    const secondCall = fetchMock.mock.calls[1];
    expect(secondCall?.[0]).toBe('/api/v1/backup/skip-gate');
    const init = secondCall?.[1] as RequestInit;
    expect(init.credentials).toBe('same-origin');
    expect((init.headers as Record<string, string>)['X-Migrate-CSRF']).toBe('csrf-secret-xyz');
  });
});
