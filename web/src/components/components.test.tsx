import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { CapacitySummary } from './CapacitySummary';
import { CompatibilityAndLimits } from './CompatibilityAndLimits';
import { DownloadHub } from './DownloadHub';
import { VirtualizedVmTable } from './VirtualizedVmTable';
import { RunnerDashboard } from '../features/runner/RunnerDashboard';
import { RunnerApiAdapter } from '../adapters/RunnerApiAdapter';
import type { CapacityReport, RunnerJob, VmPlan } from '../types/plan';
import { formatMbpsWithMBs, safeVmProgress } from '../utils/format';

function makeVm(index: number): VmPlan {
  return {
    stable_id: `vc-1:vm-${index}`,
    name: `srv-app-${index}`,
    selected: true,
    tags: [],
    power_state: index % 2 === 0 ? 'powered_on' : 'powered_off',
    vmware_tools_status: 'running',
    guest_os: 'Ubuntu 24.04',
    guest_os_family: 'linux',
    cpu_sockets: 1,
    cpu_cores_per_socket: 2,
    memory_bytes: 4 * 1024 ** 3,
    firmware: 'uefi',
    omit_iso_on_target: false,
    special_workload: 'none',
    disks: [
      {
        device_key: 'scsi0:0',
        controller_type: 'scsi_pvscsi',
        virtual_size_bytes: 50 * 1024 ** 3,
        rdm: false,
        shared: false,
        multiwriter: false,
      },
    ],
    nics: [],
    target_config: {
      cpu_model: 'x86-64-v2-AES',
      machine_type: 'q35',
      efi_policy: 'preserve_uefi_no_secure_boot',
      tpm_policy: 'none',
      boot_order: [],
      priority: 50,
      depends_on_vms: [],
      guest_adaptation_policy: 'none',
      health_checks: [],
      disk_overrides: [],
      nic_overrides: [],
    },
  };
}

describe('UI components and safety invariants', () => {
  it('virtualizes 1200 VMs and renders only a bounded DOM slice', () => {
    const vms = Array.from({ length: 1200 }, (_, i) => makeVm(i + 1));
    render(<VirtualizedVmTable vms={vms} />);

    expect(screen.getByTestId('vm-count-label')).toHaveTextContent('Angezeigt: 1200 von 1200 VMs');
    const grid = screen.getByTestId('virtualized-vm-grid');
    const renderedRows = grid.querySelectorAll('.vtable-row');
    expect(renderedRows.length).toBeGreaterThan(5);
    expect(renderedRows.length).toBeLessThan(60);
  });

  it('shows thin-provisioning and capacity exceeded warnings in CapacitySummary', () => {
    const cap: CapacityReport = {
      nodes: [],
      storages: [
        {
          storage_id: 'local-lvm',
          storage_type: 'lvmthin',
          thin_provisioned: true,
          total_bytes: 100 * 1024 ** 3,
          available_bytes: 40 * 1024 ** 3,
          virtual_disk_bytes: 200 * 1024 ** 3,
          actual_used_bytes: 30 * 1024 ** 3,
          guaranteed_worst_case_bytes: 200 * 1024 ** 3,
          staging_overhead_bytes: 20 * 1024 ** 3,
          backup_overhead_bytes: 30 * 1024 ** 3,
          conversion_overhead_bytes: 10 * 1024 ** 3,
          reserve_bytes: 39 * 1024 ** 3,
          total_required_bytes: 299 * 1024 ** 3,
          exceeds_available: true,
          unknown_disk_size_count: 0,
        },
      ],
      total_selected_vms: 2,
      total_vcpus: 4,
      total_memory_bytes: 8 * 1024 ** 3,
      total_virtual_disk_bytes: 200 * 1024 ** 3,
      total_used_disk_bytes: 30 * 1024 ** 3,
      total_worst_case_disk_bytes: 200 * 1024 ** 3,
      total_overhead_bytes: 99 * 1024 ** 3,
      storage_reserve_percent: 15,
    };

    render(<CapacitySummary capacity={cap} />);
    expect(screen.getByText(/Kapazitaet ueberschritten/i)).toBeInTheDocument();
    expect(screen.getByText(/Hinweis zu Thin-Provisioning/i)).toBeInTheDocument();
  });

  it('renders honest Docker command and clickable GitHub + MIT-Lizenz links in DownloadHub, AppHeader, and App footer', async () => {
    const { AppHeader } = await import('./AppHeader');
    const { App } = await import('../App');

    const { unmount } = render(<DownloadHub />);
    expect(screen.getByTestId('docker-run-command')).toHaveTextContent(
      'docker run --rm -p 127.0.0.1:8080:8080 -v migrate-data:/data zerolog/migrate-runner:<version>',
    );
    const dlLink = screen.getByTestId('download-github-link');
    expect(dlLink).toHaveAttribute('href', 'https://github.com/ZerologCH/zerolog-migrate');
    expect(dlLink).toHaveAttribute('target', '_blank');
    expect(dlLink).toHaveAttribute('rel', 'noopener noreferrer');
    unmount();

    const { unmount: unmountHeader } = render(
      <AppHeader
        mode="offline"
        activeView="planner"
        navItems={[{ id: 'planner', label: 'Planer' }]}
        onSelectView={vi.fn()}
        theme="light"
        onToggleTheme={vi.fn()}
      />,
    );
    const headerLink = screen.getByTestId('header-github-link');
    expect(headerLink).toHaveAttribute('href', 'https://github.com/ZerologCH/zerolog-migrate');
    expect(headerLink).toHaveAttribute('target', '_blank');
    expect(headerLink).toHaveAttribute('rel', 'noopener noreferrer');
    expect(headerLink).toHaveTextContent(/MIT/i);
    unmountHeader();

    const origWorker = globalThis.Worker;
    class StubWorker {
      onmessage: ((ev: MessageEvent) => void) | null = null;
      onerror: ((ev: ErrorEvent) => void) | null = null;
      postMessage() {}
      terminate() {}
      addEventListener() {}
      removeEventListener() {}
      dispatchEvent() {
        return false;
      }
    }
    vi.stubGlobal('Worker', StubWorker);
    try {
      render(<App />);
      const footerLink = screen.getByTestId('footer-github-link');
      expect(footerLink).toHaveAttribute('href', 'https://github.com/ZerologCH/zerolog-migrate');
      expect(footerLink).toHaveAttribute('target', '_blank');
      expect(footerLink).toHaveAttribute('rel', 'noopener noreferrer');
      expect(screen.getByRole('contentinfo')).toHaveTextContent(/MIT-Lizenz/i);
    } finally {
      vi.stubGlobal('Worker', origWorker);
    }
  });

  it('clamps progress below 100% before COMPLETED and blocks post-cutover automatic rollback', () => {
    expect(safeVmProgress('IMPORT_DISKS', 100)).toBe(99);
    expect(safeVmProgress('COMPLETED', 100)).toBe(100);
    expect(formatMbpsWithMBs(800)).toBe('800 Mbit/s (100 MB/s)');

    const job: RunnerJob = {
      job_id: 'job-1',
      plan_id: 'plan-1',
      plan_digest: 'sha256:' + 'b'.repeat(64),
      phase: 'CUTOVER',
      created_at: '2026-11-27T12:00:00Z',
      updated_at: '2026-11-27T12:05:00Z',
      paused: false,
      last_seq: 5,
      vms: [
        {
          vm_stable_id: 'vc:vm-1',
          vm_name: 'db-prod-01',
          phase: 'CUTOVER',
          progress_percent: 100,
          target_node: 'pve-01',
          target_vmid: 101,
          throughput_bytes_per_sec: 120_000_000,
          eta_min_seconds: 60,
          eta_max_seconds: 120,
          active_upid: 'UPID:pve-01:0001:qmimport',
          upids: ['UPID:pve-01:0001:qmimport'],
          backup_status: 'verified',
        },
      ],
    };

    render(
      <RunnerDashboard
        api={new RunnerApiAdapter()}
        job={job}
        events={[]}
        wsStatus="connected"
        onJobUpdated={vi.fn()}
        onRefreshJob={vi.fn()}
      />,
    );

    expect(screen.getByText('99 %')).toBeInTheDocument();
    expect(screen.getByText('MIG-ROLLBACK-PROD-BLOCKED')).toBeInTheDocument();
  });

  it('renders tested versions, guest OS and disk formats, known limits, backup/rollback and license/changelog/issues in CompatibilityAndLimits', () => {
    render(<CompatibilityAndLimits />);
    expect(screen.getByTestId('compatibility-and-limits')).toBeInTheDocument();
    expect(screen.getByText(/VMware ESXi 6.7 U3, 7.0 U3, 8.0 U3/)).toBeInTheDocument();
    expect(screen.getByText(/Proxmox VE 7.4, 8.4, 9.3.1/)).toBeInTheDocument();
    expect(screen.getByText(/Alpine Linux 3.21/)).toBeInTheDocument();
    expect(screen.getByText(/VMDK zu qcow2 \/ raw/)).toBeInTheDocument();
    expect(screen.getByText(/MIG-VM-SNAPSHOTS-PRESENT/)).toBeInTheDocument();
    expect(screen.getByText(/MIG-VM-ENCRYPTED/)).toBeInTheDocument();
    expect(screen.getByText(/MIG-VM-TPM-PRESENT/)).toBeInTheDocument();
    expect(screen.getByText(/MIG-VM-SECURE-BOOT/)).toBeInTheDocument();
    expect(screen.getByText(/MIG-VM-WINDOWS-VIRTIO-UNVERIFIED/)).toBeInTheDocument();
    expect(screen.getByText(/MIG-ROLLBACK-PROD-BLOCKED/)).toBeInTheDocument();
    expect(screen.getByTestId('compat-license-link')).toHaveAttribute(
      'href',
      'https://github.com/ZerologCH/zerolog-migrate/blob/main/LICENSE',
    );
    expect(screen.getByTestId('compat-changelog-link')).toHaveAttribute(
      'href',
      'https://github.com/ZerologCH/zerolog-migrate/commits/main',
    );
    expect(screen.getByTestId('compat-issues-link')).toHaveAttribute(
      'href',
      'https://github.com/ZerologCH/zerolog-migrate/issues',
    );
  });
});
