import type {
  BackupSkipGateRequest,
  BackupSkipGateResponse,
  Capabilities,
  ConnectionCheckResult,
  DiscoveryResult,
  DryRunReport,
  MigrationPlan,
  RunnerConnectionConfig,
  RunnerEvent,
  RunnerJob,
  SupportBundlePreview,
  ValidationResult,
} from '../types/plan';

export interface SessionInfo {
  session_id: string;
  csrf_token: string;
  expires_at: string;
}

export interface EventStreamHandlers {
  onEvent: (event: RunnerEvent) => void;
  onStatusChange: (status: 'connecting' | 'connected' | 'reconnecting' | 'closed') => void;
  onReconnectSnapshotNeeded: () => void;
}

export class RunnerApiError extends Error {
  readonly status: number;
  readonly code?: string;

  constructor(message: string, status: number, code?: string) {
    super(message);
    this.name = 'RunnerApiError';
    this.status = status;
    this.code = code;
  }
}

export class RunnerApiAdapter {
  private csrfToken: string | null = null;
  private sessionId: string | null = null;
  private readonly baseUrl: string;

  constructor(baseUrl = '') {
    this.baseUrl = baseUrl.replace(/\/$/, '');
  }

  isAuthenticated(): boolean {
    return this.csrfToken !== null;
  }

  getSessionId(): string | null {
    return this.sessionId;
  }

  private async request<T>(
    method: 'GET' | 'POST' | 'PUT' | 'DELETE',
    path: string,
    body?: unknown,
    skipCsrf = false,
  ): Promise<T> {
    const headers: Record<string, string> = {
      Accept: 'application/json',
    };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }
    if (!skipCsrf && method !== 'GET' && this.csrfToken) {
      headers['X-Migrate-CSRF'] = this.csrfToken;
    }

    const res = await fetch(`${this.baseUrl}${path}`, {
      method,
      credentials: 'same-origin',
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });

    if (!res.ok) {
      let message = `HTTP ${res.status}`;
      let code: string | undefined;
      try {
        const errJson = (await res.json()) as { error?: string; message?: string; code?: string };
        message = errJson.message ?? errJson.error ?? message;
        code = errJson.code;
      } catch {
        // Antwort war kein JSON.
      }
      if (res.status === 401) {
        this.csrfToken = null;
        this.sessionId = null;
      }
      throw new RunnerApiError(message, res.status, code);
    }

    if (res.status === 204) {
      return undefined as T;
    }
    return (await res.json()) as T;
  }

  async authenticate(bootstrapToken: string): Promise<SessionInfo> {
    const trimmed = bootstrapToken.trim();
    if (!trimmed) {
      throw new RunnerApiError('Bootstrap-Token darf nicht leer sein.', 400);
    }
    const session = await this.request<SessionInfo>(
      'POST',
      '/api/v1/auth/session',
      { bootstrap_token: trimmed },
      true,
    );
    this.csrfToken = session.csrf_token;
    this.sessionId = session.session_id;
    return session;
  }

  async logout(): Promise<void> {
    try {
      await this.request<void>('DELETE', '/api/v1/auth/session');
    } finally {
      this.csrfToken = null;
      this.sessionId = null;
    }
  }

  getCapabilities(): Promise<Capabilities> {
    return this.request<Capabilities>('GET', '/api/v1/capabilities');
  }

  testConnections(
    config: RunnerConnectionConfig,
  ): Promise<{ source: ConnectionCheckResult; target: ConnectionCheckResult }> {
    return this.request('POST', '/api/v1/connections/test', config);
  }

  confirmTlsFingerprint(payload: {
    endpoint: string;
    fingerprint_sha256: string;
    role: 'source' | 'target';
  }): Promise<{ pinned: boolean; fingerprint_sha256: string }> {
    return this.request('POST', '/api/v1/connections/tls-pin', payload);
  }

  discover(config: RunnerConnectionConfig): Promise<DiscoveryResult> {
    return this.request<DiscoveryResult>('POST', '/api/v1/discovery', config);
  }

  validatePlan(plan: MigrationPlan): Promise<ValidationResult> {
    return this.request<ValidationResult>('POST', '/api/v1/plans/validate', { plan });
  }

  dryRun(plan: MigrationPlan, skipGateToken?: string | null): Promise<DryRunReport> {
    return this.request<DryRunReport>('POST', '/api/v1/jobs/dry-run', {
      plan,
      skip_gate_token: skipGateToken ?? null,
    });
  }

  requestBackupSkipGate(req: BackupSkipGateRequest): Promise<BackupSkipGateResponse> {
    return this.request<BackupSkipGateResponse>('POST', '/api/v1/backup/skip-gate', req);
  }

  createJob(plan: MigrationPlan, skipGateToken?: string | null): Promise<RunnerJob> {
    return this.request<RunnerJob>('POST', '/api/v1/jobs', {
      plan,
      skip_gate_token: skipGateToken ?? null,
    });
  }

  listJobs(): Promise<RunnerJob[]> {
    return this.request<RunnerJob[]>('GET', '/api/v1/jobs');
  }

  getJob(jobId: string): Promise<RunnerJob> {
    return this.request<RunnerJob>('GET', `/api/v1/jobs/${encodeURIComponent(jobId)}`);
  }

  pauseJob(jobId: string): Promise<RunnerJob> {
    return this.request<RunnerJob>('POST', `/api/v1/jobs/${encodeURIComponent(jobId)}/pause`, {});
  }

  resumeJob(jobId: string): Promise<RunnerJob> {
    return this.request<RunnerJob>('POST', `/api/v1/jobs/${encodeURIComponent(jobId)}/resume`, {});
  }

  cancelJob(jobId: string): Promise<RunnerJob> {
    return this.request<RunnerJob>('POST', `/api/v1/jobs/${encodeURIComponent(jobId)}/cancel`, {});
  }

  approveCutover(jobId: string, vmStableId: string): Promise<RunnerJob> {
    return this.request<RunnerJob>(
      'POST',
      `/api/v1/jobs/${encodeURIComponent(jobId)}/vms/${encodeURIComponent(vmStableId)}/cutover`,
      { confirmed: true },
    );
  }

  acceptMigration(jobId: string, vmStableId: string): Promise<RunnerJob> {
    return this.request<RunnerJob>(
      'POST',
      `/api/v1/jobs/${encodeURIComponent(jobId)}/vms/${encodeURIComponent(vmStableId)}/accept`,
      { accepted: true },
    );
  }

  rollbackVm(
    jobId: string,
    vmStableId: string,
    confirmDiscardIsolatedTest: boolean,
  ): Promise<RunnerJob> {
    return this.request<RunnerJob>(
      'POST',
      `/api/v1/jobs/${encodeURIComponent(jobId)}/vms/${encodeURIComponent(vmStableId)}/rollback`,
      { confirm_discard_isolated_test: confirmDiscardIsolatedTest },
    );
  }

  getSupportBundlePreview(jobId: string): Promise<SupportBundlePreview> {
    return this.request<SupportBundlePreview>(
      'GET',
      `/api/v1/jobs/${encodeURIComponent(jobId)}/support-bundle?preview=true`,
    );
  }

  async downloadSupportBundle(jobId: string): Promise<string> {
    const res = await fetch(
      `${this.baseUrl}/api/v1/jobs/${encodeURIComponent(jobId)}/support-bundle`,
      {
        method: 'GET',
        credentials: 'same-origin',
      },
    );
    if (!res.ok) {
      throw new RunnerApiError(`Support-Bundle konnte nicht geladen werden (HTTP ${res.status}).`, res.status);
    }
    return res.text();
  }

  connectEvents(initialSinceSeq: number, handlers: EventStreamHandlers): () => void {
    let closed = false;
    let lastSeq = initialSinceSeq;
    let attempt = 0;
    let socket: WebSocket | null = null;
    let reconnectTimer: number | null = null;

    const buildWsUrl = (sinceSeq: number): string => {
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      return `${proto}//${window.location.host}/api/v1/events?since_seq=${sinceSeq}`;
    };

    const connect = (isReconnect: boolean) => {
      if (closed) return;
      handlers.onStatusChange(isReconnect ? 'reconnecting' : 'connecting');

      socket = new WebSocket(buildWsUrl(lastSeq));

      socket.onopen = () => {
        attempt = 0;
        handlers.onStatusChange('connected');
        if (isReconnect) {
          handlers.onReconnectSnapshotNeeded();
        }
      };

      socket.onmessage = (ev) => {
        try {
          const parsed = JSON.parse(String(ev.data)) as RunnerEvent;
          if (typeof parsed.seq === 'number' && parsed.seq > lastSeq) {
            lastSeq = parsed.seq;
          }
          handlers.onEvent(parsed);
        } catch {
          // Fehlerhafte Event-Zeile ignorieren, Verbindung stabil halten.
        }
      };

      socket.onclose = () => {
        if (closed) return;
        attempt += 1;
        const delayMs = Math.min(15000, 1000 * Math.pow(2, Math.min(attempt, 4)));
        handlers.onStatusChange('reconnecting');
        reconnectTimer = window.setTimeout(() => connect(true), delayMs);
      };

      socket.onerror = () => {
        socket?.close();
      };
    };

    connect(false);

    return () => {
      closed = true;
      if (reconnectTimer !== null) {
        window.clearTimeout(reconnectTimer);
      }
      if (socket) {
        socket.onclose = null;
        socket.close();
      }
      handlers.onStatusChange('closed');
    };
  }
}
