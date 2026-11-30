import init, {
  apply_placement_json,
  auto_map_plan_json,
  compute_plan_digest_str,
  core_version,
  export_inventory_csv,
  export_plan_json,
  generate_configs_json,
  import_plan_json,
  parse_rvtools_csv_bundle_json,
  parse_rvtools_xlsx_json,
  parse_vmx_json,
  plan_cutover_json,
  sample_cluster_plan_json,
  sample_plan_json,
  solve_placement_json,
  translate_ha_json,
  validate_plan_json,
} from '../wasm-pkg/migrate_wasm.js';
import wasmUrl from '../wasm-pkg/migrate_wasm_bg.wasm?url';

export type WorkerMethod =
  | 'samplePlan'
  | 'sampleClusterPlan'
  | 'solvePlacement'
  | 'applyPlacement'
  | 'translateHa'
  | 'planCutover'
  | 'parseRvtoolsXlsx'
  | 'parseRvtoolsCsvBundle'
  | 'parseVmx'
  | 'importPlan'
  | 'exportPlan'
  | 'exportInventoryCsv'
  | 'validatePlan'
  | 'autoMapPlan'
  | 'generateConfigs'
  | 'computeDigest'
  | 'coreVersion';

export interface WorkerRequest {
  id: number;
  method: WorkerMethod;
  payload?: unknown;
}

export interface WorkerResponse {
  id: number;
  ok: boolean;
  result?: unknown;
  error?: string;
}

let initPromise: Promise<void> | null = null;

async function ensureWasmReady(): Promise<void> {
  if (!initPromise) {
    initPromise = init({ module_or_path: wasmUrl })
      .then(() => undefined)
      .catch((err) => {
        initPromise = null;
        throw err;
      });
  }
  await initPromise;
}

function formatError(err: unknown): string {
  if (typeof err === 'string') return err;
  if (err instanceof Error) return err.message;
  return String(err);
}

self.onmessage = async (event: MessageEvent<WorkerRequest>) => {
  const { id, method, payload } = event.data;
  try {
    await ensureWasmReady();

    let result: unknown;
    switch (method) {
      case 'coreVersion':
        result = core_version();
        break;
      case 'samplePlan':
        result = JSON.parse(sample_plan_json());
        break;
      case 'sampleClusterPlan':
        result = JSON.parse(sample_cluster_plan_json());
        break;
      case 'solvePlacement':
        result = JSON.parse(solve_placement_json(JSON.stringify(payload)));
        break;
      case 'applyPlacement':
        result = JSON.parse(apply_placement_json(JSON.stringify(payload)));
        break;
      case 'translateHa': {
        const args = payload as { plan: unknown; pveMajor: number };
        result = JSON.parse(translate_ha_json(JSON.stringify(args.plan), args.pveMajor));
        break;
      }
      case 'planCutover':
        result = JSON.parse(plan_cutover_json(JSON.stringify(payload)));
        break;
      case 'parseRvtoolsXlsx': {
        const bytes = payload instanceof Uint8Array ? payload : new Uint8Array(payload as ArrayBuffer);
        result = JSON.parse(parse_rvtools_xlsx_json(bytes));
        break;
      }
      case 'parseRvtoolsCsvBundle': {
        const bundleJson = JSON.stringify(payload);
        result = JSON.parse(parse_rvtools_csv_bundle_json(bundleJson));
        break;
      }
      case 'parseVmx':
        result = JSON.parse(parse_vmx_json(String(payload ?? '')));
        break;
      case 'importPlan':
        result = JSON.parse(import_plan_json(String(payload ?? '')));
        break;
      case 'exportPlan':
        result = export_plan_json(JSON.stringify(payload));
        break;
      case 'exportInventoryCsv':
        result = export_inventory_csv(JSON.stringify(payload));
        break;
      case 'validatePlan':
        result = JSON.parse(validate_plan_json(JSON.stringify(payload)));
        break;
      case 'autoMapPlan':
        result = JSON.parse(auto_map_plan_json(JSON.stringify(payload)));
        break;
      case 'generateConfigs': {
        const args = payload as { plan: unknown; currentInterfaces?: string | null };
        result = JSON.parse(
          generate_configs_json(
            JSON.stringify(args.plan),
            args.currentInterfaces ?? undefined,
          ),
        );
        break;
      }
      case 'computeDigest':
        result = compute_plan_digest_str(JSON.stringify(payload));
        break;
      default: {
        const exhaustive: never = method;
        throw new Error(`Unbekannte Worker-Methode: ${String(exhaustive)}`);
      }
    }

    const response: WorkerResponse = { id, ok: true, result };
    self.postMessage(response);
  } catch (err) {
    const response: WorkerResponse = { id, ok: false, error: formatError(err) };
    self.postMessage(response);
  }
};
