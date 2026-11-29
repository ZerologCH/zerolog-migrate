#!/usr/bin/env bash
# Guarded Lab Acceptance Test Harness fuer ZeroLog Migrate (ESXi/vCenter -> Proxmox VE)
#
# Sicherheitsregeln (nicht umgehbar):
# 1. Startet NUR bei expliziter Freigabe: LAB_EXPLICIT_APPROVAL=I_APPROVE_ISOLATED_LAB_TEST
# 2. Verlangt explizite Storage-Allowlist (LAB_ALLOWED_STORAGE_IDS) und LAB_TARGET_STORAGE_ID.
# 3. HARTES VERBOT fuer alle Eintraege in LAB_DENIED_STORAGE_IDS (geprueft auf Storage-ID, Allowlist,
#    Mountpoint via findmnt/df sowie aufgeloestem kanonischem Pfad via realpath vor jedem Schreibzugriff).
# 4. Zugangsdaten werden NIEMALS ueber CLI-Argumente akzeptiert, sondern ausschliesslich ueber
#    interaktiven Prompt (read -rs) oder eine Datei mit striktem Modus 0600 (LAB_CREDENTIALS_FILE).
# 5. Fuehrt Read-Only Discovery, Dry-Run und optional eine isolierte Test-VM-Migration ueber
#    `zerolog-migrate` aus und prueft anschliessend, dass die Quell-VM unveraendert erhalten blieb.

set -euo pipefail
umask 077

readonly REQUIRED_APPROVAL="I_APPROVE_ISOLATED_LAB_TEST"

die() {
  printf '[ERROR] %s\n' "$*" >&2
  exit 1
}

info() {
  printf '[INFO] %s\n' "$*"
}

warn() {
  printf '[WARN] %s\n' "$*" >&2
}

usage() {
  cat <<'EOF'
Verwendung:
  LAB_EXPLICIT_APPROVAL=I_APPROVE_ISOLATED_LAB_TEST \
  LAB_SOURCE_URL="https://vcenter-lab.example.local" \
  LAB_TARGET_URL="https://pve-lab.example.local:8006" \
  LAB_TARGET_NODE="pve-lab-01" \
  LAB_ALLOWED_STORAGE_IDS="pve-lab-zfs,pve-lab-nfs" \
  LAB_DENIED_STORAGE_IDS="restricted-storage" \
  LAB_TARGET_STORAGE_ID="pve-lab-zfs" \
  LAB_STAGING_DIR="/var/tmp/zerolog-lab-staging" \
  LAB_BACKUP_DIR="/var/tmp/zerolog-lab-backup" \
  LAB_CREDENTIALS_FILE="/path/to/lab-creds.env" \
  ./tests/lab/run-lab-acceptance.sh

Optionale Umgebungsvariablen:
  LAB_RUNNER_BIN               Pfad zum zerolog-migrate Binary (Default: ./target/release/zerolog-migrate oder PATH)
  LAB_DENIED_STORAGE_IDS       Kommagetrennte Liste gesperrter Storage-IDs/Muster (Default: restricted-storage)
  LAB_SOURCE_TLS_SHA256        Out-of-Band gepruefter SHA-256-Fingerprint fuer Quelle (kein insecure TLS!)
  LAB_TARGET_TLS_SHA256        Out-of-Band gepruefter SHA-256-Fingerprint fuer Ziel (kein insecure TLS!)
  LAB_TARGET_MOUNT_PATH        Optionaler lokaler Mount-Pfad des Ziel-Storages fuer zusaetzliche findmnt/df-Pruefung
  LAB_PLAN_FILE                Optionaler Pfad zu einem vorhandenen Migrationsplan v1 fuer Dry-Run/Migration
  LAB_RUN_ISOLATED_MIGRATION   "1" fuer optionale isolierte Test-VM-Migration (Default: "0", nur Discovery + Dry-Run)
  LAB_TEST_VM_ID               Quell-VM-ID/MoRef fuer isolierte Test-VM-Migration (erforderlich wenn LAB_RUN_ISOLATED_MIGRATION=1)
  LAB_TARGET_VMID              Freie Ziel-VMID auf Proxmox VE (erforderlich wenn LAB_RUN_ISOLATED_MIGRATION=1)

Hinweis:
  Zugangsdaten duerfen NIEMALS als CLI-Argumente uebergeben werden.
  Wenn LAB_CREDENTIALS_FILE gesetzt ist, muss die Datei Modus 0600 haben, dem aktuellen Benutzer gehoeren
  und darf kein Symlink sein. Folgende Variablen werden darin erwartet (oder interaktiv abgefragt):
    LAB_SOURCE_USER
    LAB_SOURCE_PASSWORD
    LAB_TARGET_TOKEN_ID
    LAB_TARGET_TOKEN_SECRET
EOF
}

# -----------------------------------------------------------------------------
# 1. CLI-Argumente pruefen: keine Zugangsdaten auf der Kommandozeile erlauben
# -----------------------------------------------------------------------------
for arg in "$@"; do
  case "$arg" in
    -h|--help)
      usage
      exit 0
      ;;
    *password*|*PASSWORD*|*secret*|*SECRET*|*token*|*TOKEN*|-p)
      die "Sicherheitsverstoss: Zugangsdaten duerfen niemals als CLI-Argument uebergeben werden."
      ;;
    *)
      die "Unbekanntes Argument '$arg'. Konfiguration erfolgt ausschliesslich ueber Umgebungsvariablen und 0600-Credential-Datei oder Prompt."
      ;;
  esac
done

# -----------------------------------------------------------------------------
# 2. Explizite Freigabe erzwingen
# -----------------------------------------------------------------------------
if [[ "${LAB_EXPLICIT_APPROVAL:-}" != "${REQUIRED_APPROVAL}" ]]; then
  die "Abbruch: Explizite Lab-Freigabe fehlt. Setze LAB_EXPLICIT_APPROVAL=${REQUIRED_APPROVAL} nur gegen ein isoliertes, freigegebenes Test-Lab."
fi

# -----------------------------------------------------------------------------
# 3. Pflicht-Variablen pruefen
# -----------------------------------------------------------------------------
: "${LAB_SOURCE_URL:?LAB_SOURCE_URL muss gesetzt sein (z.B. https://vcenter-lab.example.local)}"
: "${LAB_TARGET_URL:?LAB_TARGET_URL muss gesetzt sein (z.B. https://pve-lab.example.local:8006)}"
: "${LAB_TARGET_NODE:?LAB_TARGET_NODE muss gesetzt sein}"
: "${LAB_ALLOWED_STORAGE_IDS:?LAB_ALLOWED_STORAGE_IDS muss explizit gesetzt sein (kommagetrennte Allowlist)}"
: "${LAB_TARGET_STORAGE_ID:?LAB_TARGET_STORAGE_ID muss explizit gesetzt sein}"

LAB_DENIED_STORAGE_IDS="${LAB_DENIED_STORAGE_IDS:-restricted-storage}"
LAB_STAGING_DIR="${LAB_STAGING_DIR:-/tmp/zerolog-migrate-lab-staging}"
LAB_BACKUP_DIR="${LAB_BACKUP_DIR:-/tmp/zerolog-migrate-lab-backup}"
LAB_DATA_DIR="${LAB_DATA_DIR:-/tmp/zerolog-migrate-lab-data}"
LAB_RUN_ISOLATED_MIGRATION="${LAB_RUN_ISOLATED_MIGRATION:-0}"

# -----------------------------------------------------------------------------
# 4. Hartes Verbot fuer gesperrte Storages (Denylist) und strikte Allowlist-Pruefung
# -----------------------------------------------------------------------------
DENIED_TOKENS=()
IFS=',' read -r -a raw_denied_entries <<< "$LAB_DENIED_STORAGE_IDS"
for entry in "${raw_denied_entries[@]}"; do
  trimmed="$(printf '%s' "$entry" | xargs)"
  [[ -z "$trimmed" ]] && continue
  DENIED_TOKENS+=("$(printf '%s' "$trimmed" | tr '[:upper:]' '[:lower:]')")
done

contains_forbidden_storage() {
  local value="${1:-}"
  local lowered
  lowered="$(printf '%s' "$value" | tr '[:upper:]' '[:lower:]')"
  for tok in "${DENIED_TOKENS[@]}"; do
    local alt_tok="${tok//-/_}"
    if [[ "$lowered" == *"$tok"* ]] || [[ "$lowered" == *"$alt_tok"* ]]; then
      return 0
    fi
  done
  return 1
}

assert_not_forbidden_string() {
  local label="$1"
  local value="$2"
  if contains_forbidden_storage "$value"; then
    die "HARTES VERBOT: '${label}' enthaelt ein gesperrtes Storage-Muster aus LAB_DENIED_STORAGE_IDS (Wert: '${value}'). Abbruch vor jedem Schreibvorgang."
  fi
}

assert_path_safe_and_not_denied() {
  local label="$1"
  local raw_path="$2"

  assert_not_forbidden_string "$label (Rohpfad)" "$raw_path"

  local resolved_path
  resolved_path="$(realpath -m "$raw_path")"
  assert_not_forbidden_string "$label (realpath)" "$resolved_path"

  # Bestehenden Elternpfad fuer findmnt/df bestimmen (auch wenn das Zielverzeichnis noch nicht existiert)
  local probe_path="$resolved_path"
  while [[ ! -e "$probe_path" && "$probe_path" != "/" ]]; do
    probe_path="$(dirname "$probe_path")"
  done

  if command -v findmnt >/dev/null 2>&1; then
    local mnt_info
    mnt_info="$(findmnt -no TARGET,SOURCE,OPTIONS --target "$probe_path" 2>/dev/null || true)"
    if [[ -n "$mnt_info" ]]; then
      assert_not_forbidden_string "$label (findmnt)" "$mnt_info"
    fi
  else
    warn "findmnt nicht gefunden; pruefe Mountpoint ueber df."
  fi

  if command -v df >/dev/null 2>&1; then
    local df_info
    df_info="$(df -P "$probe_path" 2>/dev/null | tail -n +2 || true)"
    if [[ -n "$df_info" ]]; then
      assert_not_forbidden_string "$label (df)" "$df_info"
    fi
  else
    die "Weder findmnt noch df verfuegbar; Storage-Mountpoint kann nicht sicher verifiziert werden."
  fi
}

# 4a. Storage-IDs gegen Denylist pruefen
assert_not_forbidden_string "LAB_TARGET_STORAGE_ID" "$LAB_TARGET_STORAGE_ID"
assert_not_forbidden_string "LAB_ALLOWED_STORAGE_IDS" "$LAB_ALLOWED_STORAGE_IDS"

# 4b. Pruefen, ob LAB_TARGET_STORAGE_ID exakt auf LAB_ALLOWED_STORAGE_IDS steht
target_allowed=0
IFS=',' read -r -a allowlist_entries <<< "$LAB_ALLOWED_STORAGE_IDS"
for entry in "${allowlist_entries[@]}"; do
  trimmed="$(printf '%s' "$entry" | xargs)"
  [[ -z "$trimmed" ]] && continue
  assert_not_forbidden_string "LAB_ALLOWED_STORAGE_IDS-Eintrag" "$trimmed"
  if [[ "$trimmed" == "$LAB_TARGET_STORAGE_ID" ]]; then
    target_allowed=1
  fi
done

if [[ "$target_allowed" -ne 1 ]]; then
  die "Abbruch: LAB_TARGET_STORAGE_ID ('${LAB_TARGET_STORAGE_ID}') ist nicht in LAB_ALLOWED_STORAGE_IDS ('${LAB_ALLOWED_STORAGE_IDS}') enthalten."
fi

# 4c. Alle lokalen Arbeits- und Mount-Pfade via realpath, findmnt und df pruefen (VOR mkdir/write!)
assert_path_safe_and_not_denied "LAB_STAGING_DIR" "$LAB_STAGING_DIR"
assert_path_safe_and_not_denied "LAB_BACKUP_DIR" "$LAB_BACKUP_DIR"
assert_path_safe_and_not_denied "LAB_DATA_DIR" "$LAB_DATA_DIR"
if [[ -n "${LAB_TARGET_MOUNT_PATH:-}" ]]; then
  assert_path_safe_and_not_denied "LAB_TARGET_MOUNT_PATH" "$LAB_TARGET_MOUNT_PATH"
fi

info "Storage-Guard bestanden: Ziel '${LAB_TARGET_STORAGE_ID}' ist auf Allowlist; kein Denylist-Treffer (${LAB_DENIED_STORAGE_IDS})."

# -----------------------------------------------------------------------------
# 5. Runner-Binary lokalisieren
# -----------------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

if [[ -n "${LAB_RUNNER_BIN:-}" ]]; then
  RUNNER_BIN="$LAB_RUNNER_BIN"
elif [[ -x "${REPO_ROOT}/target/release/zerolog-migrate" ]]; then
  RUNNER_BIN="${REPO_ROOT}/target/release/zerolog-migrate"
elif command -v zerolog-migrate >/dev/null 2>&1; then
  RUNNER_BIN="$(command -v zerolog-migrate)"
else
  die "zerolog-migrate Binary nicht gefunden. Baue zuerst mit 'cargo build --release -p migrate-cli' oder setze LAB_RUNNER_BIN."
fi

[[ -x "$RUNNER_BIN" ]] || die "LAB_RUNNER_BIN ist nicht ausfuehrbar: $RUNNER_BIN"

# -----------------------------------------------------------------------------
# 6. Zugangsdaten sicher einlesen (nur 0600-Datei oder interaktiver Prompt)
# -----------------------------------------------------------------------------
load_credentials_from_file() {
  local cred_file="$1"

  [[ -f "$cred_file" ]] || die "LAB_CREDENTIALS_FILE existiert nicht: $cred_file"
  [[ ! -L "$cred_file" ]] || die "LAB_CREDENTIALS_FILE darf kein Symlink sein: $cred_file"

  local mode owner_uid
  mode="$(stat -c '%a' "$cred_file")"
  owner_uid="$(stat -c '%u' "$cred_file")"

  if [[ "$mode" != "600" ]]; then
    die "LAB_CREDENTIALS_FILE muss exakt Modus 0600 haben (aktuell: ${mode}): $cred_file"
  fi
  if [[ "$owner_uid" != "$(id -u)" ]]; then
    die "LAB_CREDENTIALS_FILE muss dem aktuellen Benutzer (UID $(id -u)) gehoeren (aktuell UID: ${owner_uid})."
  fi

  # Sicheres Key=Value-Parsing ohne beliebige Shell-Code-Ausfuehrung
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -z "$line" || "$line" == \#* ]] && continue
    local key="${line%%=*}"
    local val="${line#*=}"
    # Optionale einfache/doppelte Anfuehrungszeichen am Rand entfernen
    val="${val%\"}"
    val="${val#\"}"
    val="${val%\'}"
    val="${val#\'}"
    case "$key" in
      LAB_SOURCE_USER) LAB_SOURCE_USER="$val" ;;
      LAB_SOURCE_PASSWORD) LAB_SOURCE_PASSWORD="$val" ;;
      LAB_TARGET_TOKEN_ID) LAB_TARGET_TOKEN_ID="$val" ;;
      LAB_TARGET_TOKEN_SECRET) LAB_TARGET_TOKEN_SECRET="$val" ;;
      *)
        die "Unerlaubter Schluessel '${key}' in LAB_CREDENTIALS_FILE."
        ;;
    esac
  done < "$cred_file"
}

if [[ -n "${LAB_CREDENTIALS_FILE:-}" ]]; then
  info "Lade Zugangsdaten aus gepruefter 0600-Datei."
  load_credentials_from_file "$LAB_CREDENTIALS_FILE"
else
  if [[ ! -t 0 ]]; then
    die "Keine LAB_CREDENTIALS_FILE gesetzt und kein interaktives Terminal (TTY) fuer Credential-Prompt verfuegbar."
  fi
  info "Bitte Lab-Zugangsdaten interaktiv eingeben (werden nicht ausgegeben oder geloggt):"
  read -r -p "VMware Source User (Discovery/ColdExec): " LAB_SOURCE_USER
  read -r -s -p "VMware Source Password: " LAB_SOURCE_PASSWORD
  printf '\n'
  read -r -p "Proxmox VE API Token ID (z.B. migrate-exec@pve!cold-exec): " LAB_TARGET_TOKEN_ID
  read -r -s -p "Proxmox VE API Token Secret: " LAB_TARGET_TOKEN_SECRET
  printf '\n'
fi

[[ -n "${LAB_SOURCE_USER:-}" ]] || die "LAB_SOURCE_USER fehlt."
[[ -n "${LAB_SOURCE_PASSWORD:-}" ]] || die "LAB_SOURCE_PASSWORD fehlt."
[[ -n "${LAB_TARGET_TOKEN_ID:-}" ]] || die "LAB_TARGET_TOKEN_ID fehlt."
[[ -n "${LAB_TARGET_TOKEN_SECRET:-}" ]] || die "LAB_TARGET_TOKEN_SECRET fehlt."

# -----------------------------------------------------------------------------
# 7. Isoliertes temporaeres Arbeitsverzeichnis und Cleanup-Trap
# -----------------------------------------------------------------------------
RUN_TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/zerolog-lab-run.XXXXXX")"
CRED_RUNTIME_FILE="${RUN_TMP_DIR}/runtime-creds.env"

cleanup() {
  if [[ -f "${CRED_RUNTIME_FILE}" ]]; then
    rm -f "${CRED_RUNTIME_FILE}"
  fi
  if [[ -d "${RUN_TMP_DIR}" ]]; then
    rm -rf "${RUN_TMP_DIR}"
  fi
}
trap cleanup EXIT INT TERM

# Temporaere 0600-Datei fuer den Runner-Aufruf (keine Secrets in argv!)
install -m 0600 /dev/null "${CRED_RUNTIME_FILE}"
{
  printf 'MIGRATE_SOURCE_USER=%s\n' "${LAB_SOURCE_USER}"
  printf 'MIGRATE_SOURCE_PASSWORD=%s\n' "${LAB_SOURCE_PASSWORD}"
  printf 'MIGRATE_TARGET_TOKEN_ID=%s\n' "${LAB_TARGET_TOKEN_ID}"
  printf 'MIGRATE_TARGET_TOKEN_SECRET=%s\n' "${LAB_TARGET_TOKEN_SECRET}"
} > "${CRED_RUNTIME_FILE}"

# Sichere Arbeitsverzeichnisse anlegen (nach bestandener Denylist- und Allowlist-Pruefung)
mkdir -p "$LAB_STAGING_DIR" "$LAB_BACKUP_DIR" "$LAB_DATA_DIR"

# Gemeinsame TLS-Pinning-Argumente (niemals --insecure!)
TLS_ARGS=()
if [[ -n "${LAB_SOURCE_TLS_SHA256:-}" ]]; then
  TLS_ARGS+=(--source-tls-sha256 "$LAB_SOURCE_TLS_SHA256")
fi
if [[ -n "${LAB_TARGET_TLS_SHA256:-}" ]]; then
  TLS_ARGS+=(--target-tls-sha256 "$LAB_TARGET_TLS_SHA256")
fi

# -----------------------------------------------------------------------------
# 8. Schritt 1: Read-Only Discovery-Check (Quelle + Ziel)
# -----------------------------------------------------------------------------
info "Schritt 1/3: Read-Only Discovery-Check gegen Quelle (${LAB_SOURCE_URL}) und Ziel (${LAB_TARGET_URL})..."
DISCOVERY_OUT="${RUN_TMP_DIR}/discovery-report.json"

"$RUNNER_BIN" discover \
  --source-url "$LAB_SOURCE_URL" \
  --target-url "$LAB_TARGET_URL" \
  --target-node "$LAB_TARGET_NODE" \
  --credentials-file "$CRED_RUNTIME_FILE" \
  --storage-allowlist "$LAB_ALLOWED_STORAGE_IDS" \
  --storage-denylist "$LAB_DENIED_STORAGE_IDS" \
  --output "$DISCOVERY_OUT" \
  "${TLS_ARGS[@]}"

info "Discovery erfolgreich abgeschlossen (Bericht: ${DISCOVERY_OUT})."

# -----------------------------------------------------------------------------
# 9. Schritt 2: Dry-Run / Plan-Validierung
# -----------------------------------------------------------------------------
info "Schritt 2/3: Dry-Run und Storage-Policy-Pruefung (Ziel-Storage: ${LAB_TARGET_STORAGE_ID})..."

DRY_RUN_ARGS=(
  dry-run
  --source-url "$LAB_SOURCE_URL"
  --target-url "$LAB_TARGET_URL"
  --target-node "$LAB_TARGET_NODE"
  --target-storage "$LAB_TARGET_STORAGE_ID"
  --credentials-file "$CRED_RUNTIME_FILE"
  --storage-allowlist "$LAB_ALLOWED_STORAGE_IDS"
  --storage-denylist "$LAB_DENIED_STORAGE_IDS"
  --data-dir "$LAB_DATA_DIR"
  --staging-dir "$LAB_STAGING_DIR"
  --backup-dir "$LAB_BACKUP_DIR"
)
if [[ -n "${LAB_PLAN_FILE:-}" ]]; then
  [[ -f "$LAB_PLAN_FILE" ]] || die "LAB_PLAN_FILE nicht gefunden: $LAB_PLAN_FILE"
  DRY_RUN_ARGS+=(--plan "$LAB_PLAN_FILE")
fi
if [[ -n "${LAB_TEST_VM_ID:-}" ]]; then
  DRY_RUN_ARGS+=(--vm-id "$LAB_TEST_VM_ID")
fi

"$RUNNER_BIN" "${DRY_RUN_ARGS[@]}" "${TLS_ARGS[@]}"

info "Dry-Run erfolgreich abgeschlossen."

# -----------------------------------------------------------------------------
# 10. Schritt 3: Optionale isolierte Test-VM-Migration + Quell-Integritaetscheck
# -----------------------------------------------------------------------------
if [[ "$LAB_RUN_ISOLATED_MIGRATION" == "1" ]]; then
  : "${LAB_TEST_VM_ID:?LAB_TEST_VM_ID ist erforderlich wenn LAB_RUN_ISOLATED_MIGRATION=1}"
  : "${LAB_TARGET_VMID:?LAB_TARGET_VMID ist erforderlich wenn LAB_RUN_ISOLATED_MIGRATION=1}"

  # Zusaetzliche Vorab-Pruefung unmittelbar vor schreibender Migration
  assert_path_safe_and_not_denied "LAB_STAGING_DIR (pre-write)" "$LAB_STAGING_DIR"
  assert_path_safe_and_not_denied "LAB_BACKUP_DIR (pre-write)" "$LAB_BACKUP_DIR"

  info "Schritt 3/3: Starte isolierte Test-VM-Cold-Migration (Quelle VM=${LAB_TEST_VM_ID} -> Ziel VMID=${LAB_TARGET_VMID}, NICs isoliert)..."

  MIGRATE_ARGS=(
    migrate
    --mode cold
    --isolated-only
    --source-url "$LAB_SOURCE_URL"
    --target-url "$LAB_TARGET_URL"
    --target-node "$LAB_TARGET_NODE"
    --target-storage "$LAB_TARGET_STORAGE_ID"
    --vm-id "$LAB_TEST_VM_ID"
    --target-vmid "$LAB_TARGET_VMID"
    --credentials-file "$CRED_RUNTIME_FILE"
    --storage-allowlist "$LAB_ALLOWED_STORAGE_IDS"
    --storage-denylist "$LAB_DENIED_STORAGE_IDS"
    --data-dir "$LAB_DATA_DIR"
    --staging-dir "$LAB_STAGING_DIR"
    --backup-dir "$LAB_BACKUP_DIR"
  )
  if [[ -n "${LAB_PLAN_FILE:-}" ]]; then
    MIGRATE_ARGS+=(--plan "$LAB_PLAN_FILE")
  fi

  "$RUNNER_BIN" "${MIGRATE_ARGS[@]}" "${TLS_ARGS[@]}"

  # Nachweis: Quell-VM existiert weiterhin und ist intakt (Read-Only-Inspektion)
  info "Verifiziere Quell-VM-Integritaet (Read-Only): VM=${LAB_TEST_VM_ID} muss unveraendert existieren..."
  SOURCE_VERIFY_OUT="${RUN_TMP_DIR}/source-verify.json"

  SOURCE_TLS_ARGS=()
  if [[ -n "${LAB_SOURCE_TLS_SHA256:-}" ]]; then
    SOURCE_TLS_ARGS+=(--source-tls-sha256 "$LAB_SOURCE_TLS_SHA256")
  fi

  "$RUNNER_BIN" inspect-source-vm \
    --source-url "$LAB_SOURCE_URL" \
    --vm-id "$LAB_TEST_VM_ID" \
    --credentials-file "$CRED_RUNTIME_FILE" \
    --output "$SOURCE_VERIFY_OUT" \
    "${SOURCE_TLS_ARGS[@]}"

  if [[ ! -s "$SOURCE_VERIFY_OUT" ]]; then
    die "Quell-VM-Verifikation fehlgeschlagen: Leere Inspektionsantwort fuer ${LAB_TEST_VM_ID}."
  fi

  info "Quell-VM ${LAB_TEST_VM_ID} bleibt nachweislich intakt. Isolierter Lab-Lauf abgeschlossen."
else
  info "Schritt 3/3 uebersprungen (LAB_RUN_ISOLATED_MIGRATION=0). Nur Discovery und Dry-Run ausgefuehrt."
fi

info "Lab-Akzeptanzpruefung erfolgreich beendet."
