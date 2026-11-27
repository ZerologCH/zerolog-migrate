import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  BACKUP_BACKEND_TYPES,
  DIAGNOSTIC_SEVERITIES,
  DISK_CONTROLLER_TYPES,
  DISK_FORMATS,
  EFI_POLICIES,
  EXECUTION_MODES,
  FIRMWARE_TYPES,
  GUEST_ADAPTATION_POLICIES,
  GUEST_OS_FAMILIES,
  LICENSE_STATUSES,
  MAC_POLICIES,
  PLAN_REQUIRED_FIELDS,
  POWER_STATES,
  SHUTDOWN_POLICIES,
  SOURCE_PROVIDER_TYPES,
  SPECIAL_WORKLOADS,
  TARGET_DISK_BUSES,
  TARGET_NIC_MODELS,
  TARGET_PROVIDER_TYPES,
  TARGET_STORAGE_TYPES,
  TPM_POLICIES,
  VLAN_MODES,
  VMWARE_TOOLS_STATUSES,
} from './plan';

const SCHEMA_PATH = resolve(__dirname, '../../../schemas/migration-plan.v1.schema.json');
const LEGACY_FIXTURE_PATH = resolve(
  __dirname,
  '../../../tests/fixtures/plans/legacy_v0_9_plan.json',
);

interface JsonSchema {
  required: string[];
  properties: Record<string, { enum?: (string | null)[]; properties?: Record<string, { enum?: (string | null)[] }> }>;
  $defs: Record<
    string,
    {
      required?: string[];
      properties?: Record<
        string,
        {
          enum?: (string | null)[];
          items?: { properties?: Record<string, { enum?: (string | null)[] }> };
        }
      >;
    }
  >;
}

const schema = JSON.parse(readFileSync(SCHEMA_PATH, 'utf8')) as JsonSchema;

function nonNullEnum(values: (string | null)[] | undefined): string[] {
  return (values ?? []).filter((v): v is string => v !== null);
}

describe('Schema v1 TypeScript contract drift check', () => {
  it('matches top-level required fields 1:1', () => {
    expect([...PLAN_REQUIRED_FIELDS]).toEqual(schema.required);
  });

  it('matches all enum definitions in migration-plan.v1.schema.json', () => {
    expect([...SOURCE_PROVIDER_TYPES]).toEqual(
      nonNullEnum(schema.properties.source?.properties?.provider_type?.enum),
    );
    expect([...LICENSE_STATUSES]).toEqual(
      nonNullEnum(schema.properties.source?.properties?.license_status?.enum),
    );
    expect([...TARGET_PROVIDER_TYPES]).toEqual(
      nonNullEnum(schema.properties.target?.properties?.provider_type?.enum),
    );
    expect([...BACKUP_BACKEND_TYPES]).toEqual(
      nonNullEnum(schema.properties.backup_policy?.properties?.backend_type?.enum),
    );
    expect([...EXECUTION_MODES]).toEqual(
      nonNullEnum(schema.properties.execution_settings?.properties?.mode?.enum),
    );
    expect([...SHUTDOWN_POLICIES]).toEqual(
      nonNullEnum(schema.properties.execution_settings?.properties?.shutdown_policy?.enum),
    );
    expect([...MAC_POLICIES]).toEqual(
      nonNullEnum(schema.properties.execution_settings?.properties?.mac_policy?.enum),
    );

    expect([...TARGET_STORAGE_TYPES]).toEqual(
      nonNullEnum(schema.$defs.TargetStorage?.properties?.storage_type?.enum),
    );
    expect([...VLAN_MODES]).toEqual(
      nonNullEnum(schema.$defs.NetworkMapping?.properties?.vlan_mode?.enum),
    );
    expect([...DISK_FORMATS]).toEqual(
      nonNullEnum(schema.$defs.StorageMapping?.properties?.target_format?.enum),
    );
    expect([...DISK_CONTROLLER_TYPES]).toEqual(
      nonNullEnum(schema.$defs.SourceDisk?.properties?.controller_type?.enum),
    );
    expect([...POWER_STATES]).toEqual(
      nonNullEnum(schema.$defs.VmPlan?.properties?.power_state?.enum),
    );
    expect([...VMWARE_TOOLS_STATUSES]).toEqual(
      nonNullEnum(schema.$defs.VmPlan?.properties?.vmware_tools_status?.enum),
    );
    expect([...GUEST_OS_FAMILIES]).toEqual(
      nonNullEnum(schema.$defs.VmPlan?.properties?.guest_os_family?.enum),
    );
    expect([...FIRMWARE_TYPES]).toEqual(
      nonNullEnum(schema.$defs.VmPlan?.properties?.firmware?.enum),
    );
    expect([...SPECIAL_WORKLOADS]).toEqual(
      nonNullEnum(schema.$defs.VmPlan?.properties?.special_workload?.enum),
    );
    expect([...EFI_POLICIES]).toEqual(
      nonNullEnum(schema.$defs.VmTargetConfig?.properties?.efi_policy?.enum),
    );
    expect([...TPM_POLICIES]).toEqual(
      nonNullEnum(schema.$defs.VmTargetConfig?.properties?.tpm_policy?.enum),
    );
    expect([...GUEST_ADAPTATION_POLICIES]).toEqual(
      nonNullEnum(schema.$defs.VmTargetConfig?.properties?.guest_adaptation_policy?.enum),
    );
    expect([...TARGET_DISK_BUSES]).toEqual(
      nonNullEnum(
        schema.$defs.VmTargetConfig?.properties?.disk_overrides?.items?.properties?.target_bus?.enum,
      ),
    );
    expect([...TARGET_NIC_MODELS]).toEqual(
      nonNullEnum(
        schema.$defs.VmTargetConfig?.properties?.nic_overrides?.items?.properties?.model?.enum,
      ),
    );
    expect([...DIAGNOSTIC_SEVERITIES]).toEqual(
      nonNullEnum(schema.$defs.Diagnostic?.properties?.severity?.enum),
    );
  });

  it('verifies legacy v0.9 fixture exists and uses documented 0.x fields for migration', () => {
    const legacy = JSON.parse(readFileSync(LEGACY_FIXTURE_PATH, 'utf8')) as {
      schema_version: string;
      vms: Array<{ id?: string; name: string; memory_mb?: number }>;
    };
    expect(legacy.schema_version).toBe('0.9.0');
    expect(legacy.vms.length).toBeGreaterThan(0);
    expect(legacy.vms[0]?.id).toBe('vc-old:vm-42');
    expect(legacy.vms[0]?.memory_mb).toBe(4096);
  });
});
