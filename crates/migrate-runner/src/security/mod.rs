use std::collections::HashMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Component, Path, PathBuf};
use std::sync::{OnceLock, RwLock};
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::Argon2;
use axum::http::StatusCode;
use base64::Engine as _;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rand::RngCore;
use regex::Regex;
use reqwest::{Certificate, Client};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{
    RunnerError, MIG_SEC_AUTH_REQUIRED, MIG_SEC_CSRF_INVALID, MIG_SEC_HOST_REJECTED,
    MIG_SEC_ORIGIN_REJECTED, MIG_SEC_SSRF_BLOCKED, MIG_SEC_TLS_PIN_MISMATCH,
    MIG_SEC_TLS_PIN_UNAPPROVED, MIG_STOR_GUARD_DENYLISTED, MIG_STOR_GUARD_NOT_ALLOWLISTED,
    MIG_STOR_GUARD_PATH_UNSAFE,
};

/// Generiert 32 kryptografisch zufaellige Bytes als Hex-String in Zeroizing.
pub fn generate_random_hex_32() -> Zeroizing<String> {
    let mut buf = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut buf);
    let encoded = hex::encode(buf);
    buf.zeroize();
    Zeroizing::new(encoded)
}

/// Zeitkonstanter Byte-Vergleich gegen Timing-Seitenkanaele.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Berechnet den SHA-256-Hex-Digest ueber Bytes.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

// ============================================================================
// BootstrapAuth & SessionStore
// ============================================================================

/// Verwaltet das einmalige Bootstrap-Token pro Runner-Start.
/// Das Token wird niemals geloggt und niemals in URLs uebertragen.
pub struct BootstrapAuth {
    token: Zeroizing<String>,
    token_file: PathBuf,
}

impl fmt::Debug for BootstrapAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BootstrapAuth")
            .field("token", &"[REDACTED]")
            .field("token_file", &self.token_file)
            .finish()
    }
}

impl BootstrapAuth {
    /// Erzeugt ein neues 32-Byte Bootstrap-Token und schreibt `<data_dir>/bootstrap.token`
    /// mit Dateimodus `0600` auf Unix-Systemen.
    pub fn initialize(data_dir: &Path) -> Result<Self, RunnerError> {
        fs::create_dir_all(data_dir)?;
        let token = generate_random_hex_32();
        let token_file = data_dir.join("bootstrap.token");
        write_secret_file_0600(&token_file, token.as_bytes())?;
        Ok(Self { token, token_file })
    }

    pub fn token_file(&self) -> &Path {
        &self.token_file
    }

    /// Prueft das eingereichte Bootstrap-Token zeitkonstant.
    pub fn verify(&self, candidate: &str) -> bool {
        constant_time_eq(self.token.trim().as_bytes(), candidate.trim().as_bytes())
    }

    /// Nur fuer Tests im selben Prozess: gibt den Pfad zur Token-Datei zurueck.
    #[cfg(test)]
    pub fn token_for_test(&self) -> &str {
        self.token.as_str()
    }
}

/// Schreibt sensible Daten atomar mit Modus `0600` (auf Unix).
pub fn write_secret_file_0600(path: &Path, contents: &[u8]) -> Result<(), RunnerError> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(contents)?;
    file.sync_all()?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Aktive authentifizierte Benutzersitzung.
#[derive(Clone)]
pub struct Session {
    pub session_id: String,
    pub csrf_token: Zeroizing<String>,
    pub bearer_token: Zeroizing<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("session_id", &self.session_id)
            .field("csrf_token", &"[REDACTED]")
            .field("bearer_token", &"[REDACTED]")
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Oeffentliche Antwort bei erfolgreichem Session-Austausch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionIssueResponse {
    pub session_id: String,
    pub csrf_token: String,
    pub bearer_token: String,
    pub expires_at: String,
}

/// RAM-basierter Session-Speicher mit konfigurierbarer TTL.
pub struct SessionStore {
    ttl: ChronoDuration,
    by_session_id: RwLock<HashMap<String, Session>>,
    bearer_index: RwLock<HashMap<String, String>>,
}

impl SessionStore {
    pub fn new(ttl_seconds: u64) -> Self {
        Self {
            ttl: ChronoDuration::seconds(ttl_seconds as i64),
            by_session_id: RwLock::new(HashMap::new()),
            bearer_index: RwLock::new(HashMap::new()),
        }
    }

    /// Tauscht ein gueltiges Bootstrap-Token gegen eine zeitlich begrenzte Session + CSRF-Token.
    pub fn exchange_bootstrap(
        &self,
        bootstrap: &BootstrapAuth,
        candidate_token: &str,
    ) -> Result<SessionIssueResponse, RunnerError> {
        if !bootstrap.verify(candidate_token) {
            return Err(RunnerError::coded(
                MIG_SEC_AUTH_REQUIRED,
                "Ungueltiges Bootstrap-Token.",
                Some("Aktuelles Bootstrap-Token aus bootstrap.token (Modus 0600) pruefen.".into()),
                StatusCode::UNAUTHORIZED,
            ));
        }

        let now = Utc::now();
        let expires_at = now + self.ttl;
        let session_id = format!("sess_{}", &generate_random_hex_32()[..32]);
        let csrf_token = generate_random_hex_32();
        let bearer_token = generate_random_hex_32();

        let resp = SessionIssueResponse {
            session_id: session_id.clone(),
            csrf_token: csrf_token.to_string(),
            bearer_token: bearer_token.to_string(),
            expires_at: expires_at.to_rfc3339(),
        };

        let bearer_hash = sha256_hex(bearer_token.as_bytes());
        let session = Session {
            session_id: session_id.clone(),
            csrf_token,
            bearer_token,
            created_at: now,
            expires_at,
        };

        self.by_session_id
            .write()
            .expect("session lock poisoned")
            .insert(session_id.clone(), session);
        self.bearer_index
            .write()
            .expect("bearer lock poisoned")
            .insert(bearer_hash, session_id);

        Ok(resp)
    }

    /// Validiert Cookie-Session und (bei schreibenden Anfragen) den `X-Migrate-CSRF`-Header.
    pub fn validate_cookie(
        &self,
        session_id: &str,
        csrf_header: Option<&str>,
        require_csrf: bool,
    ) -> Result<Session, RunnerError> {
        let now = Utc::now();
        let session = {
            let guard = self.by_session_id.read().expect("session lock poisoned");
            guard.get(session_id).cloned()
        };

        let Some(sess) = session else {
            return Err(RunnerError::coded(
                MIG_SEC_AUTH_REQUIRED,
                "Unbekannte oder abgelaufene Session.",
                Some("Neue Session ueber POST /api/v1/auth/session anfordern.".into()),
                StatusCode::UNAUTHORIZED,
            ));
        };

        if now >= sess.expires_at {
            self.revoke(&sess.session_id);
            return Err(RunnerError::coded(
                MIG_SEC_AUTH_REQUIRED,
                "Session ist abgelaufen.",
                Some("Neue Session ueber POST /api/v1/auth/session anfordern.".into()),
                StatusCode::UNAUTHORIZED,
            ));
        }

        if require_csrf {
            let Some(provided) = csrf_header else {
                return Err(RunnerError::coded(
                    MIG_SEC_CSRF_INVALID,
                    "Fehlender X-Migrate-CSRF-Header bei schreibender Anfrage.",
                    Some("X-Migrate-CSRF-Header aus der Session-Antwort mitsenden.".into()),
                    StatusCode::FORBIDDEN,
                ));
            };
            if !constant_time_eq(sess.csrf_token.as_bytes(), provided.trim().as_bytes()) {
                return Err(RunnerError::coded(
                    MIG_SEC_CSRF_INVALID,
                    "Ungueltiger X-Migrate-CSRF-Header.",
                    Some("Aktuelles CSRF-Token der Sitzung verwenden.".into()),
                    StatusCode::FORBIDDEN,
                ));
            }
        }

        Ok(sess)
    }

    /// Validiert einen CLI `Authorization: Bearer <token>` Header.
    pub fn validate_bearer(&self, bearer: &str) -> Result<Session, RunnerError> {
        let hash = sha256_hex(bearer.trim().as_bytes());
        let session_id = {
            let guard = self.bearer_index.read().expect("bearer lock poisoned");
            guard.get(&hash).cloned()
        };
        let Some(sid) = session_id else {
            return Err(RunnerError::coded(
                MIG_SEC_AUTH_REQUIRED,
                "Ungueltiges Bearer-Token.",
                Some(
                    "Gueltiges Session-Bearer-Token ueber POST /api/v1/auth/session beziehen."
                        .into(),
                ),
                StatusCode::UNAUTHORIZED,
            ));
        };
        let sess = self.validate_cookie(&sid, None, false)?;
        if !constant_time_eq(sess.bearer_token.as_bytes(), bearer.trim().as_bytes()) {
            return Err(RunnerError::coded(
                MIG_SEC_AUTH_REQUIRED,
                "Ungueltiges Bearer-Token.",
                None,
                StatusCode::UNAUTHORIZED,
            ));
        }
        Ok(sess)
    }

    pub fn revoke(&self, session_id: &str) {
        if let Some(sess) = self
            .by_session_id
            .write()
            .expect("session lock poisoned")
            .remove(session_id)
        {
            let hash = sha256_hex(sess.bearer_token.as_bytes());
            self.bearer_index
                .write()
                .expect("bearer lock poisoned")
                .remove(&hash);
        }
    }
}

// ============================================================================
// HostOriginGuard (DNS-Rebinding & Cross-Origin Schutz)
// ============================================================================

/// Prueft `Host`- und `Origin`-Header gegen DNS-Rebinding und Cross-Origin-Angriffe.
#[derive(Debug, Clone)]
pub struct HostOriginGuard {
    allowed_hosts: Vec<String>,
    lan_mode: bool,
}

impl HostOriginGuard {
    pub fn new(lan_mode: bool, configured_lan_hosts: &[String]) -> Self {
        let mut allowed = vec![
            "127.0.0.1".to_string(),
            "localhost".to_string(),
            "[::1]".to_string(),
            "::1".to_string(),
        ];
        if lan_mode {
            for h in configured_lan_hosts {
                let normalized = normalize_host_only(h);
                if !normalized.is_empty() && !allowed.contains(&normalized) {
                    allowed.push(normalized);
                }
            }
        }
        Self {
            allowed_hosts: allowed,
            lan_mode,
        }
    }

    pub fn allowed_hosts(&self) -> &[String] {
        &self.allowed_hosts
    }

    pub fn is_lan_mode(&self) -> bool {
        self.lan_mode
    }

    /// Validiert den HTTP `Host`-Header (Schutz gegen DNS-Rebinding).
    pub fn validate_host(&self, host_header: Option<&str>) -> Result<(), RunnerError> {
        let Some(raw) = host_header else {
            return Err(RunnerError::coded(
                MIG_SEC_HOST_REJECTED,
                "Fehlender Host-Header.",
                Some("Anfrage mit gueltigem lokalen Host-Header senden.".into()),
                StatusCode::FORBIDDEN,
            ));
        };
        let host = normalize_host_only(raw);
        if self.is_host_allowed(&host) {
            Ok(())
        } else {
            Err(RunnerError::coded(
                MIG_SEC_HOST_REJECTED,
                format!("Host-Header '{host}' ist nicht erlaubt (DNS-Rebinding-Schutz)."),
                Some(
                    "Runner nur ueber erlaubte lokale oder konfigurierte LAN-Hosts ansprechen."
                        .into(),
                ),
                StatusCode::FORBIDDEN,
            ))
        }
    }

    /// Validiert den HTTP `Origin`-Header fuer schreibende Anfragen und WebSocket-Upgrades.
    pub fn validate_origin(
        &self,
        origin_header: Option<&str>,
        is_websocket: bool,
        is_mutation: bool,
        has_bearer_auth: bool,
    ) -> Result<(), RunnerError> {
        match origin_header {
            Some(raw_origin) => {
                let trimmed = raw_origin.trim();
                if trimmed == "null" || trimmed.is_empty() {
                    return Err(RunnerError::coded(
                        MIG_SEC_ORIGIN_REJECTED,
                        "Leerer oder 'null'-Origin ist nicht erlaubt.",
                        None,
                        StatusCode::FORBIDDEN,
                    ));
                }
                let parsed = Url::parse(trimmed).map_err(|_| {
                    RunnerError::coded(
                        MIG_SEC_ORIGIN_REJECTED,
                        "Ungueltiges Origin-Header-Format.",
                        None,
                        StatusCode::FORBIDDEN,
                    )
                })?;
                if self.lan_mode && parsed.scheme() != "https" {
                    return Err(RunnerError::coded(
                        MIG_SEC_ORIGIN_REJECTED,
                        "Im LAN-Modus sind ausschliesslich HTTPS-Origins erlaubt.",
                        None,
                        StatusCode::FORBIDDEN,
                    ));
                }
                if !matches!(parsed.scheme(), "http" | "https") {
                    return Err(RunnerError::coded(
                        MIG_SEC_ORIGIN_REJECTED,
                        "Nur http/https-Origins sind zulaessig.",
                        None,
                        StatusCode::FORBIDDEN,
                    ));
                }
                let origin_host = parsed
                    .host_str()
                    .map(normalize_host_only)
                    .unwrap_or_default();
                if !self.is_host_allowed(&origin_host) {
                    return Err(RunnerError::coded(
                        MIG_SEC_ORIGIN_REJECTED,
                        format!("Cross-Origin-Anfrage von '{origin_host}' abgelehnt."),
                        Some("Nur Origins des lokalen Runners sind zugelassen.".into()),
                        StatusCode::FORBIDDEN,
                    ));
                }
                Ok(())
            }
            None => {
                // Fuer WebSocket-Upgrades ohne CLI-Bearer-Auth ist ein gueltiger Origin zwingend.
                if is_websocket && !has_bearer_auth {
                    return Err(RunnerError::coded(
                        MIG_SEC_ORIGIN_REJECTED,
                        "WebSocket-Upgrade erfordert einen gueltigen Origin-Header.",
                        Some(
                            "WebSocket aus der Runner-UI oder mit CLI Bearer-Auth verbinden."
                                .into(),
                        ),
                        StatusCode::FORBIDDEN,
                    ));
                }
                let _ = is_mutation;
                Ok(())
            }
        }
    }

    fn is_host_allowed(&self, normalized_host: &str) -> bool {
        if normalized_host.is_empty() {
            return false;
        }
        self.allowed_hosts
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(normalized_host))
    }
}

fn normalize_host_only(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.starts_with('[') {
        if let Some(end) = trimmed.find(']') {
            return trimmed[..=end].to_string();
        }
        return trimmed;
    }
    if let Some((host, _port)) = trimmed.rsplit_once(':') {
        // Nur abspalten, wenn es kein reiner IPv6-String ohne Klammern ist.
        if !host.contains(':') {
            return host.to_string();
        }
    }
    trimmed
}

// ============================================================================
// SecretVault (RAM-only + optionale AES-256-GCM / Argon2id Persistenz)
// ============================================================================

mod zeroizing_string_serde {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S>(val: &Zeroizing<String>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(val.as_str())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Zeroizing<String>, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer).map(Zeroizing::new)
    }
}

/// Im RAM gehaltene Zugangsdaten pro Verbindung (Zeroize beim Drop).
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum StoredCredential {
    VmwareBasic {
        username: String,
        #[serde(with = "zeroizing_string_serde")]
        password: Zeroizing<String>,
    },
    ProxmoxApiToken {
        token_id: String,
        #[serde(with = "zeroizing_string_serde")]
        token_secret: Zeroizing<String>,
    },
    ProxmoxPassword {
        username: String,
        #[serde(with = "zeroizing_string_serde")]
        password: Zeroizing<String>,
    },
    BackupSecret {
        username: Option<String>,
        #[serde(with = "zeroizing_string_serde")]
        secret: Zeroizing<String>,
    },
}

impl fmt::Debug for StoredCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VmwareBasic { username, .. } => f
                .debug_struct("VmwareBasic")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
            Self::ProxmoxApiToken { token_id, .. } => f
                .debug_struct("ProxmoxApiToken")
                .field("token_id", token_id)
                .field("token_secret", &"[REDACTED]")
                .finish(),
            Self::ProxmoxPassword { username, .. } => f
                .debug_struct("ProxmoxPassword")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
            Self::BackupSecret { username, .. } => f
                .debug_struct("BackupSecret")
                .field("username", username)
                .field("secret", &"[REDACTED]")
                .finish(),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct EncryptedVaultFile {
    version: u32,
    kdf: String,
    cipher: String,
    salt_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

/// Speicher fuer sensible Zugangsdaten. Standardmaessig ausschliesslich im Prozess-RAM.
#[derive(Default)]
pub struct SecretVault {
    entries: RwLock<HashMap<String, StoredCredential>>,
}

impl fmt::Debug for SecretVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.entries.read().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("SecretVault")
            .field("entry_count", &count)
            .finish()
    }
}

impl SecretVault {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, connection_id: impl Into<String>, cred: StoredCredential) {
        self.entries
            .write()
            .expect("vault lock poisoned")
            .insert(connection_id.into(), cred);
    }

    pub fn get(&self, connection_id: &str) -> Option<StoredCredential> {
        self.entries
            .read()
            .expect("vault lock poisoned")
            .get(connection_id)
            .cloned()
    }

    /// Liefert Zugangsdaten oder `RunnerError::CredentialsRequired` (z.B. nach Neustart).
    pub fn get_required(&self, connection_id: &str) -> Result<StoredCredential, RunnerError> {
        self.get(connection_id)
            .ok_or_else(|| RunnerError::CredentialsRequired {
                connection_id: connection_id.to_string(),
            })
    }

    pub fn remove(&self, connection_id: &str) {
        self.entries
            .write()
            .expect("vault lock poisoned")
            .remove(connection_id);
    }

    pub fn clear(&self) {
        self.entries.write().expect("vault lock poisoned").clear();
    }

    pub fn has_credentials(&self, connection_id: &str) -> bool {
        self.entries
            .read()
            .expect("vault lock poisoned")
            .contains_key(connection_id)
    }

    /// Optionale verschluesselte Persistenz mit Argon2id + AES-256-GCM (nur auf expliziten Wunsch).
    pub fn save_encrypted(&self, path: &Path, master_key: &str) -> Result<(), RunnerError> {
        if master_key.len() < 12 {
            return Err(RunnerError::Config(
                "Master-Key fuer verschluesselten Vault muss mindestens 12 Zeichen lang sein."
                    .to_string(),
            ));
        }

        let snapshot = self.entries.read().expect("vault lock poisoned").clone();
        let mut plaintext = Zeroizing::new(serde_json::to_vec(&snapshot)?);

        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut salt);
        rand::thread_rng().fill_bytes(&mut nonce_bytes);

        let mut derived_key = Zeroizing::new([0u8; 32]);
        Argon2::default()
            .hash_password_into(master_key.as_bytes(), &salt, derived_key.as_mut())
            .map_err(|e| {
                RunnerError::Internal(format!("Argon2id-Ableitung fehlgeschlagen: {e}"))
            })?;

        let cipher = Aes256Gcm::new_from_slice(derived_key.as_ref())
            .map_err(|e| RunnerError::Internal(format!("AES-256-GCM Initialisierung: {e}")))?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_ref())
            .map_err(|e| RunnerError::Internal(format!("Vault-Verschluesselung: {e}")))?;

        plaintext.zeroize();

        let payload = EncryptedVaultFile {
            version: 1,
            kdf: "argon2id".to_string(),
            cipher: "aes-256-gcm".to_string(),
            salt_b64: base64::engine::general_purpose::STANDARD.encode(salt),
            nonce_b64: base64::engine::general_purpose::STANDARD.encode(nonce_bytes),
            ciphertext_b64: base64::engine::general_purpose::STANDARD.encode(ciphertext),
        };

        let bytes = serde_json::to_vec_pretty(&payload)?;
        write_secret_file_0600(path, &bytes)?;
        Ok(())
    }

    /// Laedt einen mit `save_encrypted` geschriebenen Vault ueber den expliziten Master-Key.
    pub fn load_encrypted(path: &Path, master_key: &str) -> Result<Self, RunnerError> {
        let raw = fs::read(path)?;
        let file: EncryptedVaultFile = serde_json::from_slice(&raw)?;

        let salt = base64::engine::general_purpose::STANDARD
            .decode(&file.salt_b64)
            .map_err(|e| RunnerError::Config(format!("Ungueltiges Vault-Salt: {e}")))?;
        let nonce_bytes = base64::engine::general_purpose::STANDARD
            .decode(&file.nonce_b64)
            .map_err(|e| RunnerError::Config(format!("Ungueltige Vault-Nonce: {e}")))?;
        let ciphertext = base64::engine::general_purpose::STANDARD
            .decode(&file.ciphertext_b64)
            .map_err(|e| RunnerError::Config(format!("Ungueltiger Vault-Ciphertext: {e}")))?;

        if nonce_bytes.len() != 12 {
            return Err(RunnerError::Config(
                "Ungueltige AES-256-GCM Nonce-Laenge.".to_string(),
            ));
        }

        let mut derived_key = Zeroizing::new([0u8; 32]);
        Argon2::default()
            .hash_password_into(master_key.as_bytes(), &salt, derived_key.as_mut())
            .map_err(|e| {
                RunnerError::Internal(format!("Argon2id-Ableitung fehlgeschlagen: {e}"))
            })?;

        let cipher = Aes256Gcm::new_from_slice(derived_key.as_ref())
            .map_err(|e| RunnerError::Internal(format!("AES-256-GCM Initialisierung: {e}")))?;
        let nonce = Nonce::from_slice(&nonce_bytes);
        let plaintext =
            Zeroizing::new(cipher.decrypt(nonce, ciphertext.as_ref()).map_err(|_| {
                RunnerError::Unauthorized(
                "Vault konnte nicht entschluesselt werden (falscher Master-Key oder beschaedigt)."
                    .to_string(),
            )
            })?);

        let entries: HashMap<String, StoredCredential> = serde_json::from_slice(&plaintext)?;
        Ok(Self {
            entries: RwLock::new(entries),
        })
    }
}

// ============================================================================
// Zentrale Redaktion (Logs, Fehler, Support-Bundles)
// ============================================================================

/// Entfernt Passwoerter, Tokens, Cookies, Private Keys und Zugangsdaten aus Texten.
pub fn redact_sensitive(input: &str) -> String {
    static PEM_RE: OnceLock<Regex> = OnceLock::new();
    static PVE_TOKEN_RE: OnceLock<Regex> = OnceLock::new();
    static BEARER_RE: OnceLock<Regex> = OnceLock::new();
    static COOKIE_RE: OnceLock<Regex> = OnceLock::new();
    static JSON_SECRET_RE: OnceLock<Regex> = OnceLock::new();
    static XML_PASS_RE: OnceLock<Regex> = OnceLock::new();
    static URL_CRED_RE: OnceLock<Regex> = OnceLock::new();
    static KV_SECRET_RE: OnceLock<Regex> = OnceLock::new();

    let pem_re = PEM_RE.get_or_init(|| {
        Regex::new(
            r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        )
        .unwrap()
    });
    let pve_re = PVE_TOKEN_RE.get_or_init(|| {
        Regex::new(r"(?i)(PVEAPIToken|PVEAuthCookie|CSRFPreventionToken)=[^\s;,]+").unwrap()
    });
    let bearer_re = BEARER_RE
        .get_or_init(|| Regex::new(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+").unwrap());
    let cookie_re =
        COOKIE_RE.get_or_init(|| Regex::new(r"(?im)^(Set-Cookie|Cookie)\s*:\s*[^\r\n]+").unwrap());
    let json_secret_re = JSON_SECRET_RE.get_or_init(|| {
        Regex::new(
            r#"(?i)("(?:password|passwd|secret|token|token_secret|api_key|apikey|passphrase|csrf_token|bearer_token|bootstrap_token|ticket|CSRFPreventionToken)"\s*:\s*)"[^"]*""#,
        )
        .unwrap()
    });
    let xml_pass_re = XML_PASS_RE.get_or_init(|| {
        Regex::new(r"(?is)(<[a-z0-9_:]*password[^>]*>).*?(</[a-z0-9_:]*password>)").unwrap()
    });
    let url_cred_re = URL_CRED_RE
        .get_or_init(|| Regex::new(r"(?i)([a-z][a-z0-9+.-]*://[^/\s:@]+):[^/\s@]+@").unwrap());
    let kv_secret_re = KV_SECRET_RE.get_or_init(|| {
        Regex::new(r"(?i)\b(password|passwd|secret|token|api_key)\s*=\s*[^\s&;,]+").unwrap()
    });

    let s = pem_re.replace_all(input, "[REDACTED_PRIVATE_KEY]");
    let s = pve_re.replace_all(&s, "$1=[REDACTED]");
    let s = bearer_re.replace_all(&s, "$1 [REDACTED]");
    let s = cookie_re.replace_all(&s, "$1: [REDACTED]");
    let s = json_secret_re.replace_all(&s, r#"$1"[REDACTED]""#);
    let s = xml_pass_re.replace_all(&s, "$1[REDACTED]$2");
    let s = url_cred_re.replace_all(&s, "$1:[REDACTED]@");
    let s = kv_secret_re.replace_all(&s, "$1=[REDACTED]");
    s.into_owned()
}

// ============================================================================
// Outbound URL / SSRF Guard & TLS Pinning Policy
// ============================================================================

/// Prueft ausgehende Hypervisor-/Export-URLs gegen SSRF, unsicheres HTTP,
/// eingebettete Zugangsdaten und Link-Local/Metadata-IPs.
pub fn validate_outbound_url(
    raw_url: &str,
    allowed_hosts: &[String],
    allow_local_http: bool,
) -> Result<Url, RunnerError> {
    let parsed = Url::parse(raw_url).map_err(|e| {
        RunnerError::coded(
            MIG_SEC_SSRF_BLOCKED,
            format!("Ungueltige ausgehende URL: {e}"),
            None,
            StatusCode::BAD_REQUEST,
        )
    })?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(RunnerError::coded(
            MIG_SEC_SSRF_BLOCKED,
            "Ausgehende URLs duerfen niemals eingebettete Zugangsdaten enthalten.",
            Some("Zugangsdaten ausschliesslich ueber den SecretVault bereitstellen.".into()),
            StatusCode::BAD_REQUEST,
        ));
    }

    let host_str = parsed.host_str().ok_or_else(|| {
        RunnerError::coded(
            MIG_SEC_SSRF_BLOCKED,
            "Ausgehende URL enthaelt keinen gueltigen Hostnamen.",
            None,
            StatusCode::BAD_REQUEST,
        )
    })?;

    let is_loopback_host = is_loopback_hostname(host_str);
    match parsed.scheme() {
        "https" => {}
        "http" if allow_local_http && is_loopback_host => {}
        other => {
            return Err(RunnerError::coded(
                MIG_SEC_SSRF_BLOCKED,
                format!("Unsicheres Schema '{other}' fuer ausgehende Verbindung blockiert (nur HTTPS erlaubt)."),
                Some("HTTPS-Endpoint verwenden.".into()),
                StatusCode::FORBIDDEN,
            ));
        }
    }

    if let Ok(ip) = host_str
        .trim_matches(|c| c == '[' || c == ']')
        .parse::<IpAddr>()
    {
        if is_blocked_metadata_or_link_local(ip) {
            return Err(RunnerError::coded(
                MIG_SEC_SSRF_BLOCKED,
                format!(
                    "Ziel-IP '{ip}' ist als Link-Local-, Metadata- oder Spezialadresse blockiert."
                ),
                Some("Nur autorisierte Hypervisor-Hosts ansprechen.".into()),
                StatusCode::FORBIDDEN,
            ));
        }
    }

    let normalized_target = normalize_host_only(host_str);
    let host_authorized = allowed_hosts
        .iter()
        .any(|h| normalize_host_only(h).eq_ignore_ascii_case(&normalized_target));
    if !host_authorized {
        return Err(RunnerError::coded(
            MIG_SEC_SSRF_BLOCKED,
            format!("Ziel-Host '{normalized_target}' steht nicht auf der Liste autorisierter Inventory-Hosts."),
            Some("Host ueber die konfigurierte Hypervisor-Verbindung autorisieren.".into()),
            StatusCode::FORBIDDEN,
        ));
    }

    Ok(parsed)
}

/// Prueft eine Redirect-Antwort: Cross-Host-Redirects sind strikt verboten.
pub fn validate_redirect_target(
    original_url: &Url,
    location_header: &str,
    allowed_hosts: &[String],
    allow_local_http: bool,
) -> Result<Url, RunnerError> {
    let resolved = original_url.join(location_header).map_err(|e| {
        RunnerError::coded(
            MIG_SEC_SSRF_BLOCKED,
            format!("Ungueltiges Redirect-Ziel: {e}"),
            None,
            StatusCode::FORBIDDEN,
        )
    })?;
    let validated = validate_outbound_url(resolved.as_str(), allowed_hosts, allow_local_http)?;
    if validated.host_str() != original_url.host_str()
        || validated.port_or_known_default() != original_url.port_or_known_default()
    {
        return Err(RunnerError::coded(
            MIG_SEC_SSRF_BLOCKED,
            "Cross-Host-Redirect wurde aus Sicherheitsgruenden blockiert.",
            Some("Direkten Endpoint des autorisierten Hypervisors verwenden.".into()),
            StatusCode::FORBIDDEN,
        ));
    }
    Ok(validated)
}

fn is_loopback_hostname(host: &str) -> bool {
    let clean = host.trim_matches(|c| c == '[' || c == ']');
    if clean.eq_ignore_ascii_case("localhost") {
        return true;
    }
    clean
        .parse::<IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

fn is_blocked_metadata_or_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            // 169.254.0.0/16 (Link-Local inkl. Cloud-Metadata 169.254.169.254)
            (octets[0] == 169 && octets[1] == 254)
                || v4 == Ipv4Addr::UNSPECIFIED
                || v4.is_multicast()
                || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            // fe80::/10 Link-Local
            (seg0 & 0xffc0) == 0xfe80 || v6 == Ipv6Addr::UNSPECIFIED || v6.is_multicast()
        }
    }
}

/// TLS-Vertrauensrichtlinie ohne globales Abschalten der Zertifikatspruefung.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum TlsPinPolicy {
    #[default]
    SystemRoots,
    CustomCaPem {
        ca_pem: String,
    },
    PinnedLeafSha256 {
        expected_sha256: String,
        operator_approved: bool,
        #[serde(default)]
        trusted_cert_pem: Option<String>,
    },
}

impl TlsPinPolicy {
    /// Normalisiert einen SHA-256-Fingerprint (`:` / Leerzeichen entfernen, Kleinbuchstaben).
    pub fn normalize_fingerprint(fp: &str) -> String {
        fp.chars()
            .filter(|c| c.is_ascii_hexdigit())
            .map(|c| c.to_ascii_lowercase())
            .collect()
    }

    /// Parst einen oder mehrere kommagetrennte SHA-256-Fingerprints (z.B. vCenter + ESXi-Hosts).
    pub fn parse_fingerprint_list(raw: &str) -> Result<Vec<String>, RunnerError> {
        let mut out = Vec::new();
        for part in raw.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let norm = Self::normalize_fingerprint(trimmed);
            if norm.len() != 64 || !norm.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(RunnerError::Config(
                    "Pinned SHA-256 Fingerprint muss genau 64 Hex-Zeichen enthalten.".to_string(),
                ));
            }
            if !out.contains(&norm) {
                out.push(norm);
            }
        }
        if out.is_empty() {
            return Err(RunnerError::Config(
                "Pinned SHA-256 Fingerprint darf nicht leer sein.".to_string(),
            ));
        }
        Ok(out)
    }

    /// Prueft den beobachteten Leaf-Zertifikats-Fingerprint (DER-Bytes oder Hex-String).
    pub fn verify_observed_fingerprint_hex(&self, observed_hex: &str) -> Result<(), RunnerError> {
        if let Self::PinnedLeafSha256 {
            expected_sha256,
            operator_approved,
            ..
        } = self
        {
            if !operator_approved {
                return Err(RunnerError::coded(
                    MIG_SEC_TLS_PIN_UNAPPROVED,
                    "Zertifikats-Pinning erfordert eine explizite Operator-Freigabe.",
                    Some("SHA-256-Fingerprint pruefen und explizit freigeben.".into()),
                    StatusCode::FORBIDDEN,
                ));
            }
            let allowed_pins = Self::parse_fingerprint_list(expected_sha256).map_err(|_| {
                RunnerError::coded(
                    MIG_SEC_TLS_PIN_MISMATCH,
                    format!(
                        "Ungueltiger erwarteter TLS-Zertifikats-Fingerprint: {expected_sha256}"
                    ),
                    Some("64-stelligen SHA-256-Fingerprint konfigurieren.".into()),
                    StatusCode::BAD_GATEWAY,
                )
            })?;
            let observed = Self::normalize_fingerprint(observed_hex);
            let matched = observed.len() == 64
                && allowed_pins
                    .iter()
                    .any(|exp| constant_time_eq(exp.as_bytes(), observed.as_bytes()));
            if !matched {
                return Err(RunnerError::coded(
                    MIG_SEC_TLS_PIN_MISMATCH,
                    format!(
                        "TLS-Zertifikats-Fingerprint stimmt nicht ueberein (erwartet: {}, beobachtet: {observed}).",
                        allowed_pins.join(",")
                    ),
                    Some(
                        "Moeglicher Zertifikatswechsel oder MITM-Angriff. Verbindung gestoppt bis zur manuellen Pruefung."
                            .into(),
                    ),
                    StatusCode::BAD_GATEWAY,
                ));
            }
        }
        Ok(())
    }

    pub fn verify_observed_cert_der(&self, cert_der: &[u8]) -> Result<(), RunnerError> {
        let observed = sha256_hex(cert_der);
        self.verify_observed_fingerprint_hex(&observed)
    }

    /// Erstellt einen sicheren `reqwest::Client` mit rustls und `redirect::Policy::none()`.
    /// Verwendet NIEMALS `danger_accept_invalid_certs(true)`.
    ///
    /// `timeout` gilt als Verbindungsaufbau- und Lese-Leerlauf-Timeout, nicht als Gesamtdauer:
    /// NFC-Disk-Downloads und PVE-Uploads grosser Disks dauern legitim viele Minuten
    /// (Live-Lab: 40-GB-Windows-Disk brach mit Gesamt-Timeout nach 60 s ab).
    pub fn build_http_client(&self, timeout: Duration) -> Result<Client, RunnerError> {
        let mut builder = Client::builder()
            .connect_timeout(timeout)
            .read_timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .use_rustls_tls();

        match self {
            Self::SystemRoots => {}
            Self::CustomCaPem { ca_pem } => {
                let cert = Certificate::from_pem(ca_pem.as_bytes()).map_err(|e| {
                    RunnerError::Config(format!("Ungueltiges Custom-CA-Zertifikat (PEM): {e}"))
                })?;
                builder = builder.add_root_certificate(cert);
            }
            Self::PinnedLeafSha256 {
                expected_sha256,
                operator_approved,
                trusted_cert_pem: _,
            } => {
                if !operator_approved {
                    return Err(RunnerError::coded(
                        MIG_SEC_TLS_PIN_UNAPPROVED,
                        "Zertifikats-Pinning ohne explizite Operator-Freigabe ist blockiert.",
                        Some("Fingerprint pruefen und operator_approved=true setzen.".into()),
                        StatusCode::FORBIDDEN,
                    ));
                }
                let allowed_pins = Self::parse_fingerprint_list(expected_sha256)?;
                let verifier = std::sync::Arc::new(PinnedSha256CertVerifier::new(allowed_pins));
                let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
                let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .map_err(|e| {
                        RunnerError::Internal(format!("TLS-Konfiguration fehlgeschlagen: {e}"))
                    })?
                    .dangerous()
                    .with_custom_certificate_verifier(verifier)
                    .with_no_client_auth();
                builder = builder.use_preconfigured_tls(tls_cfg);
            }
        }

        builder.build().map_err(|e| {
            RunnerError::Internal(format!("HTTP-Client konnte nicht erstellt werden: {e}"))
        })
    }
}

/// Kryptografischer rustls Leaf-Zertifikats-Pin-Verifier (prueft exakten SHA-256-Fingerprint
/// des End-Entity-Zertifikats gegen eine oder mehrere freigegebene Pins sowie die echte
/// TLS-Handshake-Signatur ohne `insecure`-Bypass).
#[derive(Debug)]
struct PinnedSha256CertVerifier {
    allowed_sha256: Vec<String>,
    algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl PinnedSha256CertVerifier {
    fn new(allowed_sha256: Vec<String>) -> Self {
        Self {
            allowed_sha256,
            algs: rustls::crypto::ring::default_provider().signature_verification_algorithms,
        }
    }
}

impl rustls::client::danger::ServerCertVerifier for PinnedSha256CertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let observed = sha256_hex(end_entity.as_ref());
        if self
            .allowed_sha256
            .iter()
            .any(|exp| constant_time_eq(exp.as_bytes(), observed.as_bytes()))
        {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Other(rustls::OtherError(std::sync::Arc::new(
                    std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "TLS-Zertifikats-Fingerprint stimmt nicht ueberein (erwartet: {}, beobachtet: {})",
                            self.allowed_sha256.join(","),
                            observed
                        ),
                    ),
                ))),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algs.supported_schemes()
    }
}

// ============================================================================
// StoragePathGuard (Storage-ID, Mountpoint & kanonisierter Pfad)
// ============================================================================

/// Erzwingt Storage-Allowlist und Storage-Denylist vor jedem Schreibvorgang.
/// Prueft Storage-ID, Mountpoint UND aufgeloesten kanonischen Dateisystempfad.
#[derive(Debug, Clone, Default)]
pub struct StoragePathGuard {
    allowlist: Vec<String>,
    denylist: Vec<String>,
}

impl StoragePathGuard {
    pub fn new(allowlist: Vec<String>, denylist: Vec<String>) -> Self {
        Self {
            allowlist,
            denylist,
        }
    }

    pub fn allowlist(&self) -> &[String] {
        &self.allowlist
    }

    pub fn denylist(&self) -> &[String] {
        &self.denylist
    }

    /// Prueft ausschliesslich gegen die Denylist (z.B. fuer einen temporaeren PVE-Import-Staging-Storage).
    pub fn check_denylist_only(&self, storage_id: &str) -> Result<(), RunnerError> {
        for denied in &self.denylist {
            let d = denied.trim();
            if !d.is_empty() && storage_id.eq_ignore_ascii_case(d) {
                return Err(RunnerError::coded(
                    MIG_STOR_GUARD_DENYLISTED,
                    format!(
                        "Schreibzugriff auf gesperrten Storage '{storage_id}' (Denylist) blockiert."
                    ),
                    Some("Explizit freigegebenen Ziel-Storage konfigurieren.".into()),
                    StatusCode::FORBIDDEN,
                ));
            }
        }
        Ok(())
    }

    /// Prueft eine Storage-ID sowie optional Mountpoint und konkreten Schreibpfad.
    pub fn check_write_target(
        &self,
        storage_id: Option<&str>,
        mount_path: Option<&Path>,
        write_path: Option<&Path>,
    ) -> Result<(), RunnerError> {
        if storage_id.is_none() && mount_path.is_none() && write_path.is_none() {
            return Err(RunnerError::coded(
                MIG_STOR_GUARD_PATH_UNSAFE,
                "Uneindeutiges Schreibziel: weder Storage-ID noch Pfad angegeben.",
                None,
                StatusCode::BAD_REQUEST,
            ));
        }

        let mut canonical_paths: Vec<PathBuf> = Vec::new();

        if let Some(mp) = mount_path {
            ensure_no_traversal_or_symlink(mp)?;
            canonical_paths.push(resolve_canonical_or_ancestor(mp)?);
        }

        if let Some(wp) = write_path {
            ensure_no_traversal_or_symlink(wp)?;
            canonical_paths.push(resolve_canonical_or_ancestor(wp)?);
        }

        // 1. Denylist hat immer Vorrang (ID, Mountpoint und kanonisierter Pfad)
        for denied in &self.denylist {
            let d = denied.trim();
            if d.is_empty() {
                continue;
            }
            if let Some(id) = storage_id {
                if id.eq_ignore_ascii_case(d) {
                    return Err(RunnerError::coded(
                        MIG_STOR_GUARD_DENYLISTED,
                        format!(
                            "Schreibzugriff auf gesperrten Storage '{id}' (Denylist) blockiert."
                        ),
                        Some("Explizit freigegebenen Ziel-Storage konfigurieren.".into()),
                        StatusCode::FORBIDDEN,
                    ));
                }
            }
            if let Some(mp) = mount_path {
                if path_matches_rule(mp, d) {
                    return Err(RunnerError::coded(
                        MIG_STOR_GUARD_DENYLISTED,
                        format!(
                            "Schreibzugriff auf gesperrten Mountpoint '{}' (Denylist '{d}') blockiert.",
                            mp.display()
                        ),
                        Some("Anderen, nicht gesperrten Zielpfad verwenden.".into()),
                        StatusCode::FORBIDDEN,
                    ));
                }
            }
            for canon in &canonical_paths {
                if path_matches_rule(canon, d) {
                    return Err(RunnerError::coded(
                        MIG_STOR_GUARD_DENYLISTED,
                        format!(
                            "Schreibzugriff auf kanonisierten Pfad '{}' (Denylist '{d}') blockiert.",
                            canon.display()
                        ),
                        Some("Zielpfad liegt auf einem gesperrten Datentraeger.".into()),
                        StatusCode::FORBIDDEN,
                    ));
                }
            }
        }

        // 2. Allowlist pruefen (falls nicht leer, muss mindestens ID, Mountpoint oder kanonisierter Pfad passen)
        if !self.allowlist.is_empty() {
            let mut matched = false;
            for allowed in &self.allowlist {
                let a = allowed.trim();
                if a.is_empty() {
                    continue;
                }
                if let Some(id) = storage_id {
                    if id.eq_ignore_ascii_case(a) {
                        matched = true;
                        break;
                    }
                }
                if let Some(mp) = mount_path {
                    if path_matches_rule(mp, a) {
                        matched = true;
                        break;
                    }
                }
                if canonical_paths.iter().any(|c| path_matches_rule(c, a)) {
                    matched = true;
                    break;
                }
            }

            if !matched {
                let label = storage_id
                    .map(String::from)
                    .or_else(|| write_path.map(|p| p.display().to_string()))
                    .or_else(|| mount_path.map(|p| p.display().to_string()))
                    .unwrap_or_else(|| "unbekannt".to_string());
                return Err(RunnerError::coded(
                    MIG_STOR_GUARD_NOT_ALLOWLISTED,
                    format!("Schreibziel '{label}' ist nicht in der konfigurierten Storage-Allowlist enthalten."),
                    Some("Ziel-Storage oder Pfad explizit in storage_allowlist aufnehmen.".into()),
                    StatusCode::FORBIDDEN,
                ));
            }
        }

        Ok(())
    }
}

/// Prueft, dass ein Pfad kein `..` (Traversal) und keinen Symlink enthaelt.
pub fn ensure_no_traversal_or_symlink(path: &Path) -> Result<(), RunnerError> {
    if path.as_os_str().is_empty() {
        return Err(RunnerError::coded(
            MIG_STOR_GUARD_PATH_UNSAFE,
            "Leerer Dateipfad ist nicht erlaubt.",
            None,
            StatusCode::BAD_REQUEST,
        ));
    }

    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(RunnerError::coded(
                MIG_STOR_GUARD_PATH_UNSAFE,
                format!(
                    "Pfadtraversal ('..') im Pfad '{}' blockiert.",
                    path.display()
                ),
                Some("Kanonischen Pfad ohne '..' verwenden.".into()),
                StatusCode::FORBIDDEN,
            ));
        }
    }

    // Pruefe alle existierenden Praefixe inkl. Zielpfad selbst auf Symlinks.
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp.as_os_str());
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return Err(RunnerError::coded(
                    MIG_STOR_GUARD_PATH_UNSAFE,
                    format!(
                        "Symlink im Schreibpfad '{}' ist aus Sicherheitsgruenden blockiert.",
                        cur.display()
                    ),
                    Some("Direkten physischen Pfad ohne Symlinks verwenden.".into()),
                    StatusCode::FORBIDDEN,
                ));
            }
        }
    }

    Ok(())
}

/// Loest den Pfad kanonisch auf (oder den naechsten existierenden Vorfahren + verbleibende Segmente).
pub fn resolve_canonical_or_ancestor(path: &Path) -> Result<PathBuf, RunnerError> {
    if path.exists() {
        return fs::canonicalize(path).map_err(|e| {
            RunnerError::coded(
                MIG_STOR_GUARD_PATH_UNSAFE,
                format!(
                    "Pfad '{}' konnte nicht kanonisiert werden: {e}",
                    path.display()
                ),
                None,
                StatusCode::BAD_REQUEST,
            )
        });
    }

    let mut remaining: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = path.to_path_buf();
    while !cur.exists() {
        let Some(name) = cur.file_name() else {
            break;
        };
        remaining.push(name.to_os_string());
        if !cur.pop() {
            break;
        }
    }

    let mut base = if cur.exists() {
        fs::canonicalize(&cur).map_err(|e| {
            RunnerError::coded(
                MIG_STOR_GUARD_PATH_UNSAFE,
                format!(
                    "Basis-Pfad '{}' konnte nicht kanonisiert werden: {e}",
                    cur.display()
                ),
                None,
                StatusCode::BAD_REQUEST,
            )
        })?
    } else {
        return Err(RunnerError::coded(
            MIG_STOR_GUARD_PATH_UNSAFE,
            format!(
                "Kein existierender Basis-Pfad fuer '{}' gefunden.",
                path.display()
            ),
            None,
            StatusCode::BAD_REQUEST,
        ));
    };

    for seg in remaining.into_iter().rev() {
        base.push(seg);
    }
    Ok(base)
}

fn path_matches_rule(path: &Path, rule: &str) -> bool {
    let rule_path = Path::new(rule);
    if rule_path.is_absolute() {
        if let Ok(canon_rule) = fs::canonicalize(rule_path) {
            if path.starts_with(&canon_rule) {
                return true;
            }
        }
        if path.starts_with(rule_path) {
            return true;
        }
    }
    // Auch Namenssegment-Abgleich (z.B. Storage-ID im Mount-Pfad `/mnt/pve/<storage-id>`).
    path.components().any(|c| {
        c.as_os_str()
            .to_str()
            .map(|s| s.eq_ignore_ascii_case(rule))
            .unwrap_or(false)
    })
}
