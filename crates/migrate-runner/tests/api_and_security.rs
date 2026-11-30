mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::sync::Arc;

use base64::Engine;
use common::{make_plan, make_vm};
use migrate_core::models::PowerState;
use migrate_runner::api::{build_router, AppState};
use migrate_runner::backup::LocalDirectoryBackupBackend;
use migrate_runner::config::RunnerConfig;
use migrate_runner::conversion::QemuImgConverter;
use migrate_runner::orchestrator::ProviderBundle;
use migrate_runner::providers::fake::{FakeSourceProvider, FakeTargetProvider};
use migrate_runner::security::{redact_sensitive, SecretVault, StoragePathGuard, StoredCredential};
use reqwest::StatusCode;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zeroize::Zeroizing;

#[test]
fn lan_mode_requires_tls_and_auth_and_non_loopback_requires_lan_mode() {
    let tmp = TempDir::new().unwrap();

    // 1. LAN-Modus ohne TLS wird abgelehnt
    let cfg_no_tls = RunnerConfig {
        listen_addr: "0.0.0.0:8443".to_string(),
        lan_mode: true,
        auth_enabled: true,
        tls_cert_path: None,
        tls_key_path: None,
        data_dir: tmp.path().join("d1"),
        staging_dir: tmp.path().join("s1"),
        ..RunnerConfig::default()
    };
    assert!(cfg_no_tls.validate().is_err());

    // 2. LAN-Modus ohne Auth wird abgelehnt
    let cert = tmp.path().join("cert.pem");
    let key = tmp.path().join("key.pem");
    fs::write(&cert, "dummy-cert").unwrap();
    fs::write(&key, "dummy-key").unwrap();
    let cfg_no_auth = RunnerConfig {
        listen_addr: "0.0.0.0:8443".to_string(),
        lan_mode: true,
        auth_enabled: false,
        tls_cert_path: Some(cert),
        tls_key_path: Some(key),
        data_dir: tmp.path().join("d2"),
        staging_dir: tmp.path().join("s2"),
        ..RunnerConfig::default()
    };
    assert!(cfg_no_auth.validate().is_err());

    // 3. Nicht-Loopback ohne lan_mode wird abgelehnt
    let cfg_remote_no_lan = RunnerConfig {
        listen_addr: "192.168.1.50:8080".to_string(),
        lan_mode: false,
        data_dir: tmp.path().join("d3"),
        staging_dir: tmp.path().join("s3"),
        ..RunnerConfig::default()
    };
    assert!(cfg_remote_no_lan.validate().is_err());
}

#[test]
fn secret_vault_encrypted_persistence_and_redaction_rules() {
    let tmp = TempDir::new().unwrap();
    let vault_file = tmp.path().join("vault.enc");

    let vault = SecretVault::new();
    vault.insert(
        "vsphere",
        StoredCredential::VmwareBasic {
            username: "admin@vsphere.local".to_string(),
            password: Zeroizing::new("UltraSecretVmware#2026".to_string()),
        },
    );
    vault.insert(
        "pve",
        StoredCredential::ProxmoxApiToken {
            token_id: "mig@pve!tok".to_string(),
            token_secret: Zeroizing::new("99999999-aaaa-bbbb-cccc-1234567890ab".to_string()),
        },
    );

    // Debug-Ausgabe darf niemals Klartext-Passwort enthalten
    let dbg_str = format!("{:?}", vault.get("vsphere").unwrap());
    assert!(!dbg_str.contains("UltraSecretVmware#2026"));
    assert!(dbg_str.contains("[REDACTED]"));

    // Verschluesseltes Speichern + Laden (Argon2id + AES-256-GCM)
    vault
        .save_encrypted(&vault_file, "MyStrongVaultPassphrase!42")
        .unwrap();
    let on_disk = fs::read_to_string(&vault_file).unwrap();
    assert!(!on_disk.contains("UltraSecretVmware#2026"));
    assert!(!on_disk.contains("99999999-aaaa-bbbb"));

    // Falsches Passwort schlaegt fehl
    assert!(SecretVault::load_encrypted(&vault_file, "WrongPassphrase!99").is_err());

    // Richtiges Passwort stellt Credentials wieder her
    let vault2 = SecretVault::load_encrypted(&vault_file, "MyStrongVaultPassphrase!42").unwrap();
    assert!(vault2.has_credentials("vsphere"));
    assert!(vault2.has_credentials("pve"));

    // Log-/Bundle-Redaktion
    let raw_log = r#"Authorization: Bearer tok_super_secret_123
PVEAPIToken=migrate@pve!t1=my-secret-uuid-9876
"password": "PlaintextPassword123!"
Cookie: migrate_session=abcdef1234567890"#;
    let clean = redact_sensitive(raw_log);
    assert!(!clean.contains("tok_super_secret_123"));
    assert!(!clean.contains("my-secret-uuid-9876"));
    assert!(!clean.contains("PlaintextPassword123!"));
    assert!(!clean.contains("abcdef1234567890"));
    assert!(clean.contains("[REDACTED]"));
}

#[tokio::test]
async fn runner_http_api_security_dns_rebinding_csrf_ws_replay_and_redacted_bundle() {
    let tmp = TempDir::new().unwrap();
    let data_dir = tmp.path().join("data");
    let staging_dir = tmp.path().join("staging");
    let backup_dir = tmp.path().join("backups");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&staging_dir).unwrap();
    fs::create_dir_all(&backup_dir).unwrap();

    let cfg = RunnerConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        data_dir: data_dir.clone(),
        staging_dir: staging_dir.clone(),
        ..RunnerConfig::default()
    };

    let app_state = AppState::initialize(cfg).unwrap();

    // Bootstrap-Token-Datei existiert und hat strikte Unix-Rechte 0600!
    let token_path = app_state.bootstrap.token_file().to_path_buf();
    assert!(token_path.is_file());
    let mode = fs::metadata(&token_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "bootstrap.token muss Modus 0600 haben");
    let bootstrap_token = fs::read_to_string(&token_path).unwrap().trim().to_string();

    // Fake-Provider einhaengen
    let plan = make_plan(
        vec![make_vm(
            "vm-api-1",
            "api-test-vm",
            301,
            PowerState::PoweredOn,
            vec![],
        )],
        false,
        None,
    );
    let source = Arc::new(FakeSourceProvider::new(plan.vms.clone()));
    let target = Arc::new(FakeTargetProvider::new(
        plan.target.nodes.clone(),
        plan.target.storages.clone(),
        plan.target.networks.clone(),
        StoragePathGuard::new(vec!["local-dir".to_string()], Vec::new()),
    ));
    let backup = Arc::new(LocalDirectoryBackupBackend::new(
        backup_dir,
        Some(StoragePathGuard::new(Vec::new(), Vec::new())),
        Some(staging_dir.clone()),
    ));
    let converter = Arc::new(QemuImgConverter::detect(staging_dir, None));
    app_state.set_providers(Arc::new(ProviderBundle {
        source_inventory: source.clone(),
        source_control: source.clone(),
        source_export: source,
        target_inventory: target.clone(),
        target_provisioning: target,
        backup,
        converter,
    }));

    // Sensiblen Test-Event ins Journal schreiben, um Support-Bundle-Redaktion und WS-Replay zu beweisen
    let _ = app_state.state.emit_event(
        "job_redact_probe",
        Some("vm-api-1"),
        "info",
        "MIG-TEST-EVENT",
        "Probe mit password=LeakMeNever999 und PVEAPIToken=root@pam!id=SecretVal777",
    );

    let router = build_router(app_state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");

    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    let client = reqwest::Client::new();

    // 1. Embedded Runner-UI unter `/` liefert 200 + Security-Header
    let ui_resp = client.get(format!("{base}/")).send().await.unwrap();
    assert_eq!(ui_resp.status(), StatusCode::OK);
    assert_eq!(
        ui_resp.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(ui_resp.headers().get("x-frame-options").unwrap(), "DENY");
    assert_eq!(
        ui_resp.headers().get("referrer-policy").unwrap(),
        "no-referrer"
    );

    // 2. DNS-Rebinding: boesartiger Host-Header wird mit 403 blockiert!
    let bad_host = client
        .get(format!("{base}/api/v1/health"))
        .header("Host", "evil.attacker.example:8080")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_host.status(), StatusCode::FORBIDDEN);
    let bad_host_body = bad_host.text().await.unwrap();
    assert!(bad_host_body.contains("MIG-SEC-HOST-REJECTED"));

    // 3. Cross-Origin POST wird mit 403 blockiert!
    let bad_origin = client
        .post(format!("{base}/api/v1/auth/session"))
        .header("Origin", "https://evil.example")
        .json(&serde_json::json!({"bootstrap_token": bootstrap_token}))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);
    assert!(bad_origin
        .text()
        .await
        .unwrap()
        .contains("MIG-SEC-ORIGIN-REJECTED"));

    // 4. Unauthentifizierter Aufruf auf geschuetzten Endpunkt -> 401
    let unauth = client
        .get(format!("{base}/api/v1/capabilities"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 5. Authentifizierung ueber Bootstrap-Token -> Session-Cookie + CSRF + Bearer
    let sess_resp = client
        .post(format!("{base}/api/v1/auth/session"))
        .header("Origin", format!("http://127.0.0.1:{}", addr.port()))
        .json(&serde_json::json!({"bootstrap_token": bootstrap_token}))
        .send()
        .await
        .unwrap();
    assert_eq!(sess_resp.status(), StatusCode::OK);
    let set_cookie = sess_resp
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    let cookie_pair = set_cookie.split(';').next().unwrap().to_string();
    let sess_json: serde_json::Value = sess_resp.json().await.unwrap();
    let csrf = sess_json["csrf_token"].as_str().unwrap().to_string();
    let bearer = sess_json["bearer_token"].as_str().unwrap().to_string();

    // 6. Cookie-Mutation OHNE CSRF-Header -> 403!
    let no_csrf = client
        .post(format!("{base}/api/v1/plans"))
        .header("Cookie", &cookie_pair)
        .header("Origin", format!("http://127.0.0.1:{}", addr.port()))
        .json(&plan)
        .send()
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    // 7. Cookie-Mutation MIT CSRF-Header -> 200 OK
    let saved_plan = client
        .post(format!("{base}/api/v1/plans"))
        .header("Cookie", &cookie_pair)
        .header("X-Migrate-CSRF", &csrf)
        .header("Origin", format!("http://127.0.0.1:{}", addr.port()))
        .json(&plan)
        .send()
        .await
        .unwrap();
    assert_eq!(saved_plan.status(), StatusCode::OK);
    let saved_json: serde_json::Value = saved_plan.json().await.unwrap();
    let plan_digest = saved_json["plan_digest"].as_str().unwrap().to_string();

    // 8. Capabilities pruefen (Warm-Migration explizit deaktiviert)
    let caps: serde_json::Value = client
        .get(format!("{base}/api/v1/capabilities"))
        .header("Authorization", format!("Bearer {bearer}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(caps["cold_migration_supported"], true);
    assert_eq!(caps["warm_migration_supported"], false);
    assert_eq!(caps["qemu_img_available"], true);

    // 9. Dry-Run ohne Backup-Skip-Token -> can_start == false
    let dry_no_skip: serde_json::Value = client
        .post(format!("{base}/api/v1/jobs/dry-run"))
        .header("Authorization", format!("Bearer {bearer}"))
        .json(&serde_json::json!({"plan": saved_json}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dry_no_skip["can_start"], false);

    // 10. Backup-Skip-Gate Token ausstellen -> Dry-Run jetzt can_start == true
    let skip_resp: serde_json::Value = client
        .post(format!("{base}/api/v1/backup/skip-gate"))
        .header("Authorization", format!("Bearer {bearer}"))
        .json(&serde_json::json!({
            "plan_digest": plan_digest,
            "vm_ids": ["vm-api-1"],
            "risk_acknowledged": true,
            "reason": "Externes Backup vorhanden und geprueft"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let skip_token = skip_resp["skip_token"].as_str().unwrap().to_string();

    let dry_with_skip: serde_json::Value = client
        .post(format!("{base}/api/v1/jobs/dry-run"))
        .header("Authorization", format!("Bearer {bearer}"))
        .json(&serde_json::json!({
            "plan": saved_json,
            "skip_gate_token": skip_token
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dry_with_skip["can_start"], true);
    assert_eq!(dry_with_skip["backup_skip_token_valid"], true);

    // 11. Support-Bundle Vorschau + Download: Secrets muessen redigiert sein!
    let preview: serde_json::Value = client
        .get(format!("{base}/api/v1/support-bundle?preview=true"))
        .header("Authorization", format!("Bearer {bearer}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(preview["redacted_fields_count"].as_u64().unwrap() >= 2);

    let bundle_text = client
        .get(format!("{base}/api/v1/support-bundle"))
        .header("Authorization", format!("Bearer {bearer}"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!bundle_text.contains("LeakMeNever999"));
    assert!(!bundle_text.contains("SecretVal777"));
    assert!(bundle_text.contains("[REDACTED]"));

    // 12. WebSocket Origin-Schutz: boeser Origin auf /api/v1/events -> 403
    let ws_key = base64::engine::general_purpose::STANDARD.encode(b"0123456789abcdef");
    let mut bad_ws = TcpStream::connect(addr).await.unwrap();
    let bad_req = format!(
        "GET /api/v1/events?since_seq=0 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://evil.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\nAuthorization: Bearer {bearer}\r\n\r\n",
        addr.port()
    );
    bad_ws.write_all(bad_req.as_bytes()).await.unwrap();
    let mut resp_buf = vec![0u8; 1024];
    let n = bad_ws.read(&mut resp_buf).await.unwrap();
    let bad_ws_resp = String::from_utf8_lossy(&resp_buf[..n]);
    assert!(
        bad_ws_resp.starts_with("HTTP/1.1 403"),
        "Erwartete 403 fuer fremden WS-Origin, bekam: {bad_ws_resp}"
    );

    // 13. WebSocket Authentifizierung + `since_seq=0` Event-Replay
    let mut good_ws = TcpStream::connect(addr).await.unwrap();
    let good_req = format!(
        "GET /api/v1/events?since_seq=0 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1:{}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\nAuthorization: Bearer {bearer}\r\n\r\n",
        addr.port(),
        addr.port()
    );
    good_ws.write_all(good_req.as_bytes()).await.unwrap();
    let mut ws_buf = vec![0u8; 4096];
    let mut collected = Vec::new();
    for _ in 0..4 {
        let read_res = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            good_ws.read(&mut ws_buf),
        )
        .await;
        match read_res {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(k)) => {
                collected.extend_from_slice(&ws_buf[..k]);
                if String::from_utf8_lossy(&collected).contains("MIG-TEST-EVENT") {
                    break;
                }
            }
            Ok(Err(_)) => break,
        }
    }
    let ws_str = String::from_utf8_lossy(&collected);
    assert!(
        ws_str.starts_with("HTTP/1.1 101"),
        "Erwartete 101 Switching Protocols, bekam: {ws_str}"
    );
    assert!(
        ws_str.contains("MIG-TEST-EVENT"),
        "WS Replay muss persistiertes Event ab since_seq=0 liefern: {ws_str}"
    );
}

#[test]
fn cli_doctor_parse_validate_and_dry_run_smoke_test() {
    let workspace_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| workspace_root.join("target"));
    let cli_bin = target_dir.join("debug/zerolog-migrate");
    if !cli_bin.is_file() {
        let status = Command::new(env!("CARGO"))
            .args(["build", "--quiet", "-p", "migrate-cli"])
            .current_dir(workspace_root)
            .status()
            .expect("cargo build -p migrate-cli");
        assert!(
            status.success(),
            "cargo build -p migrate-cli fehlgeschlagen"
        );
    }
    assert!(
        cli_bin.is_file(),
        "CLI-Binary muss existieren: {}",
        cli_bin.display()
    );

    // 1. doctor (gibt strukturiertes JSON aus)
    let out = Command::new(&cli_bin)
        .arg("doctor")
        .output()
        .expect("zerolog-migrate doctor");
    assert!(out.status.success());
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["qemu_img_available"], true);
    assert_eq!(doc["cold_migration_supported"], true);
    // CLI-doctor: Warm (CBT + Snapshots, ohne VDDK) haengt an qemu-img (Delta-Patches).
    assert_eq!(doc["warm_migration_supported"], doc["qemu_img_available"]);

    // 2. parse + validate auf synthetischer VMX-Fixture
    let tmp = TempDir::new().unwrap();
    let plan_out = tmp.path().join("parsed.json");
    let vmx_fixture = workspace_root.join("tests/fixtures/vmx/sample-linux.vmx");
    if vmx_fixture.is_file() {
        let parse_out = Command::new(&cli_bin)
            .arg("parse")
            .arg("--format")
            .arg("vmx")
            .arg("--input")
            .arg(&vmx_fixture)
            .arg("--output")
            .arg(&plan_out)
            .output()
            .expect("zerolog-migrate parse");
        assert!(
            parse_out.status.success(),
            "parse stderr: {}",
            String::from_utf8_lossy(&parse_out.stderr)
        );
        assert!(plan_out.is_file());

        let val_out = Command::new(&cli_bin)
            .arg("validate")
            .arg("--plan")
            .arg(&plan_out)
            .arg("--json")
            .output()
            .expect("zerolog-migrate validate");
        let val_json: serde_json::Value = serde_json::from_slice(&val_out.stdout).unwrap();
        assert!(val_json["plan_digest"]
            .as_str()
            .unwrap()
            .starts_with("sha256:"));
    }
}
