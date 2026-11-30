import type {
  CutoverPlan,
  HaTranslation,
  PlacementResult,
} from '../types/cluster';
import type {
  AutoMapResponse,
  Diagnostic,
  GeneratedConfigs,
  MigrationPlan,
  ParseResult,
  ParseStats,
  ValidationResult,
} from '../types/plan';
import type { CoreClient, CsvBundleFile } from '../workers/coreClient';

export const OFFLINE_STORAGE_KEY = 'zerolog_migrate_offline_plan_v1';

export interface OfflineState {
  plan: MigrationPlan | null;
  validation: ValidationResult | null;
  parseDiagnostics: Diagnostic[];
  parseStats: ParseStats | null;
  generatedConfigs: GeneratedConfigs | null;
  localSaveEnabled: boolean;
  hasLocalSavedData: boolean;
}

export class OfflineAdapter {
  private readonly core: CoreClient;
  private localSaveEnabled = false;

  constructor(core: CoreClient) {
    this.core = core;
  }

  getLocalSaveEnabled(): boolean {
    return this.localSaveEnabled;
  }

  hasLocalSavedData(): boolean {
    try {
      return window.localStorage.getItem(OFFLINE_STORAGE_KEY) !== null;
    } catch {
      return false;
    }
  }

  setLocalSaveEnabled(enabled: boolean, currentPlan: MigrationPlan | null): void {
    this.localSaveEnabled = enabled;
    if (enabled && currentPlan) {
      this.persistIfAllowed(currentPlan);
    }
  }

  persistIfAllowed(plan: MigrationPlan): void {
    if (!this.localSaveEnabled) return;
    try {
      window.localStorage.setItem(OFFLINE_STORAGE_KEY, JSON.stringify(plan));
    } catch {
      // Speicherlimit im Browser erreicht; In-Memory-Zustand bleibt gueltig.
    }
  }

  clearLocalStorage(): void {
    this.localSaveEnabled = false;
    try {
      window.localStorage.removeItem(OFFLINE_STORAGE_KEY);
    } catch {
      // Ignorieren, falls Browser-Speicher gesperrt ist.
    }
  }

  async restoreFromLocalStorage(): Promise<MigrationPlan | null> {
    let raw: string | null = null;
    try {
      raw = window.localStorage.getItem(OFFLINE_STORAGE_KEY);
    } catch {
      return null;
    }
    if (!raw) return null;
    return this.core.importPlan(raw);
  }

  coreVersion(): Promise<string> {
    return this.core.coreVersion();
  }

  async loadSamplePlan(): Promise<{ plan: MigrationPlan; validation: ValidationResult }> {
    const plan = await this.core.samplePlan();
    const validation = await this.core.validatePlan(plan);
    const enriched: MigrationPlan = { ...plan, plan_digest: validation.plan_digest };
    this.persistIfAllowed(enriched);
    return { plan: enriched, validation };
  }

  async loadSampleClusterPlan(): Promise<{ plan: MigrationPlan; validation: ValidationResult }> {
    const plan = await this.core.sampleClusterPlan();
    const validation = await this.core.validatePlan(plan);
    const enriched: MigrationPlan = { ...plan, plan_digest: validation.plan_digest };
    this.persistIfAllowed(enriched);
    return { plan: enriched, validation };
  }

  /** Reine Pruefung ohne Aenderung am Plan. */
  solvePlacement(plan: MigrationPlan): Promise<PlacementResult> {
    return this.core.solvePlacement(plan);
  }

  /** Setzt target_node je VM im Plan und validiert den neuen Plan erneut. */
  async applyPlacement(plan: MigrationPlan): Promise<{
    plan: MigrationPlan;
    result: PlacementResult;
    validation: ValidationResult;
  }> {
    const res = await this.core.applyPlacement(plan);
    const validation = await this.core.validatePlan(res.plan);
    const enriched: MigrationPlan = { ...res.plan, plan_digest: validation.plan_digest };
    this.persistIfAllowed(enriched);
    return { plan: enriched, result: res.result, validation };
  }

  translateHa(plan: MigrationPlan, pveMajor: number): Promise<HaTranslation> {
    return this.core.translateHa(plan, pveMajor);
  }

  planCutover(plan: MigrationPlan): Promise<CutoverPlan> {
    return this.core.planCutover(plan);
  }

  async importFiles(files: File[]): Promise<{
    plan: MigrationPlan;
    validation: ValidationResult;
    parseDiagnostics: Diagnostic[];
    parseStats: ParseStats | null;
  }> {
    if (files.length === 0) {
      throw new Error('Keine Datei ausgewaehlt.');
    }

    const lowerNames = files.map((f) => f.name.toLowerCase());
    const allCsv = lowerNames.every((n) => n.endsWith('.csv'));

    let parseResult: ParseResult | null = null;
    let plan: MigrationPlan;

    if (allCsv) {
      const bundle: CsvBundleFile[] = await Promise.all(
        files.map(async (file) => ({
          name: file.name,
          bytes: Array.from(new Uint8Array(await file.arrayBuffer())),
        })),
      );
      parseResult = await this.core.parseRvtoolsCsvBundle(bundle);
      plan = parseResult.plan;
    } else if (files.length === 1) {
      const file = files[0]!;
      const lower = lowerNames[0]!;
      if (lower.endsWith('.xlsx')) {
        const bytes = new Uint8Array(await file.arrayBuffer());
        parseResult = await this.core.parseRvtoolsXlsx(bytes);
        plan = parseResult.plan;
      } else if (lower.endsWith('.vmx')) {
        const raw = await file.text();
        parseResult = await this.core.parseVmx(raw);
        plan = parseResult.plan;
      } else if (lower.endsWith('.json')) {
        const raw = await file.text();
        plan = await this.core.importPlan(raw);
      } else {
        throw new Error(
          `Dateiformat "${file.name}" wird nicht unterstuetzt. Erlaubt sind RVTools XLSX, CSV, VMX oder Plan-JSON.`,
        );
      }
    } else {
      throw new Error(
        'Mehrere Dateien koennen nur als RVTools-CSV-Buendel gemeinsam importiert werden (z.B. vInfo.csv, vDisk.csv, vNetwork.csv).',
      );
    }

    const validation = await this.core.validatePlan(plan);
    const enriched: MigrationPlan = { ...plan, plan_digest: validation.plan_digest };
    this.persistIfAllowed(enriched);
    return {
      plan: enriched,
      validation,
      parseDiagnostics: parseResult?.diagnostics ?? [],
      parseStats: parseResult?.stats ?? null,
    };
  }

  async validatePlan(plan: MigrationPlan): Promise<ValidationResult> {
    this.persistIfAllowed(plan);
    return this.core.validatePlan(plan);
  }

  async autoMapPlan(plan: MigrationPlan): Promise<{
    mapped: AutoMapResponse;
    validation: ValidationResult;
  }> {
    const mapped = await this.core.autoMapPlan(plan);
    const validation = await this.core.validatePlan(mapped.plan);
    mapped.plan = { ...mapped.plan, plan_digest: validation.plan_digest };
    this.persistIfAllowed(mapped.plan);
    return { mapped, validation };
  }

  generateConfigs(
    plan: MigrationPlan,
    currentInterfaces?: string | null,
  ): Promise<GeneratedConfigs> {
    return this.core.generateConfigs(plan, currentInterfaces);
  }

  exportPlanJson(plan: MigrationPlan): Promise<string> {
    return this.core.exportPlan(plan);
  }

  exportInventoryCsv(plan: MigrationPlan): Promise<string> {
    return this.core.exportInventoryCsv(plan);
  }

  dispose(): void {
    this.core.dispose();
  }
}
