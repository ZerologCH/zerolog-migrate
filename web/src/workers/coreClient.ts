import type {
  ApplyPlacementResponse,
  CutoverPlan,
  HaTranslation,
  PlacementResult,
} from '../types/cluster';
import type {
  AutoMapResponse,
  GeneratedConfigs,
  MigrationPlan,
  ParseResult,
  ValidationResult,
} from '../types/plan';
import type { WorkerMethod, WorkerRequest, WorkerResponse } from './coreWorker';

export interface CsvBundleFile {
  name: string;
  content?: string;
  bytes?: number[];
}

export interface CoreClient {
  coreVersion(): Promise<string>;
  samplePlan(): Promise<MigrationPlan>;
  sampleClusterPlan(): Promise<MigrationPlan>;
  solvePlacement(plan: MigrationPlan): Promise<PlacementResult>;
  applyPlacement(plan: MigrationPlan): Promise<ApplyPlacementResponse<MigrationPlan>>;
  translateHa(plan: MigrationPlan, pveMajor: number): Promise<HaTranslation>;
  planCutover(plan: MigrationPlan): Promise<CutoverPlan>;
  parseRvtoolsXlsx(bytes: Uint8Array): Promise<ParseResult>;
  parseRvtoolsCsvBundle(files: CsvBundleFile[]): Promise<ParseResult>;
  parseVmx(raw: string): Promise<ParseResult>;
  importPlan(raw: string): Promise<MigrationPlan>;
  exportPlan(plan: MigrationPlan): Promise<string>;
  exportInventoryCsv(plan: MigrationPlan): Promise<string>;
  validatePlan(plan: MigrationPlan): Promise<ValidationResult>;
  autoMapPlan(plan: MigrationPlan): Promise<AutoMapResponse>;
  generateConfigs(
    plan: MigrationPlan,
    currentInterfaces?: string | null,
  ): Promise<GeneratedConfigs>;
  computeDigest(plan: MigrationPlan): Promise<string>;
  dispose(): void;
}

interface PendingCall {
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
}

export class WasmCoreClient implements CoreClient {
  private worker: Worker | null = null;
  private nextId = 1;
  private pending = new Map<number, PendingCall>();

  private ensureWorker(): Worker {
    if (!this.worker) {
      this.worker = new Worker(new URL('./coreWorker.ts', import.meta.url), {
        type: 'module',
      });
      this.worker.onmessage = (event: MessageEvent<WorkerResponse>) => {
        const msg = event.data;
        const entry = this.pending.get(msg.id);
        if (!entry) return;
        this.pending.delete(msg.id);
        if (msg.ok) {
          entry.resolve(msg.result);
        } else {
          entry.reject(new Error(msg.error ?? 'Unbekannter WASM-Worker-Fehler'));
        }
      };
      this.worker.onerror = (err) => {
        const error = new Error(err.message || 'Web-Worker-Ausfuehrungsfehler');
        for (const [, entry] of this.pending) {
          entry.reject(error);
        }
        this.pending.clear();
      };
    }
    return this.worker;
  }

  private call<T>(method: WorkerMethod, payload?: unknown, transfer?: Transferable[]): Promise<T> {
    const worker = this.ensureWorker();
    const id = this.nextId++;
    const req: WorkerRequest = { id, method, payload };
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, {
        resolve: (value) => resolve(value as T),
        reject,
      });
      if (transfer && transfer.length > 0) {
        worker.postMessage(req, transfer);
      } else {
        worker.postMessage(req);
      }
    });
  }

  coreVersion(): Promise<string> {
    return this.call<string>('coreVersion');
  }

  samplePlan(): Promise<MigrationPlan> {
    return this.call<MigrationPlan>('samplePlan');
  }

  sampleClusterPlan(): Promise<MigrationPlan> {
    return this.call<MigrationPlan>('sampleClusterPlan');
  }

  solvePlacement(plan: MigrationPlan): Promise<PlacementResult> {
    return this.call<PlacementResult>('solvePlacement', plan);
  }

  applyPlacement(plan: MigrationPlan): Promise<ApplyPlacementResponse<MigrationPlan>> {
    return this.call<ApplyPlacementResponse<MigrationPlan>>('applyPlacement', plan);
  }

  translateHa(plan: MigrationPlan, pveMajor: number): Promise<HaTranslation> {
    return this.call<HaTranslation>('translateHa', { plan, pveMajor });
  }

  planCutover(plan: MigrationPlan): Promise<CutoverPlan> {
    return this.call<CutoverPlan>('planCutover', plan);
  }

  parseRvtoolsXlsx(bytes: Uint8Array): Promise<ParseResult> {
    const copy = new Uint8Array(bytes);
    return this.call<ParseResult>('parseRvtoolsXlsx', copy, [copy.buffer]);
  }

  parseRvtoolsCsvBundle(files: CsvBundleFile[]): Promise<ParseResult> {
    return this.call<ParseResult>('parseRvtoolsCsvBundle', files);
  }

  parseVmx(raw: string): Promise<ParseResult> {
    return this.call<ParseResult>('parseVmx', raw);
  }

  importPlan(raw: string): Promise<MigrationPlan> {
    return this.call<MigrationPlan>('importPlan', raw);
  }

  exportPlan(plan: MigrationPlan): Promise<string> {
    return this.call<string>('exportPlan', plan);
  }

  exportInventoryCsv(plan: MigrationPlan): Promise<string> {
    return this.call<string>('exportInventoryCsv', plan);
  }

  validatePlan(plan: MigrationPlan): Promise<ValidationResult> {
    return this.call<ValidationResult>('validatePlan', plan);
  }

  autoMapPlan(plan: MigrationPlan): Promise<AutoMapResponse> {
    return this.call<AutoMapResponse>('autoMapPlan', plan);
  }

  generateConfigs(
    plan: MigrationPlan,
    currentInterfaces?: string | null,
  ): Promise<GeneratedConfigs> {
    return this.call<GeneratedConfigs>('generateConfigs', {
      plan,
      currentInterfaces: currentInterfaces ?? null,
    });
  }

  computeDigest(plan: MigrationPlan): Promise<string> {
    return this.call<string>('computeDigest', plan);
  }

  dispose(): void {
    if (this.worker) {
      this.worker.terminate();
      this.worker = null;
    }
    this.pending.clear();
  }
}
