use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use axum::http::StatusCode;
use futures_util::TryStreamExt;
use migrate_core::models::{
    DiskControllerType, FirmwareType, GuestOsFamily, LicenseStatus, PowerState, SourceDisk,
    SourceNic, SourceProviderType, VlanMode, VmPlan, VmTargetConfig, VmwareToolsStatus,
};
use quick_xml::events::Event;
use quick_xml::Reader;
use reqwest::Client;
use url::Url;

use crate::error::{
    RunnerError, MIG_SEC_SSRF_BLOCKED, MIG_SRC_HARD_POWEROFF_UNAPPROVED, MIG_SRC_LEASE_EXPIRED,
    MIG_SRC_LICENSE_EXPORT_DENIED,
};
use crate::providers::traits::{
    DiskByteStream, ExportDiskDescriptor, ExportLease, SourceCapabilities, SourceControl,
    SourceExport, SourceInventory,
};
use crate::security::{
    validate_outbound_url, validate_redirect_target, SecretVault, StoredCredential, TlsPinPolicy,
};

#[derive(Debug, Clone)]
pub struct VmwareConfig {
    pub connection_id: String,
    pub endpoint: String,
    pub provider_type: SourceProviderType,
    pub allowed_hosts: Vec<String>,
    pub tls_policy: TlsPinPolicy,
    pub allow_local_http: bool,
    pub timeout_seconds: u64,
}

/// Geparste vSphere/ESXi-API-Version (`major.minor`) fuer versionsspezifische SOAP-Anpassungen (6.0–9.0+).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct VsphereVersion {
    pub major: u32,
    pub minor: u32,
}

impl VsphereVersion {
    pub fn parse(raw: &str) -> Option<Self> {
        let mut nums = raw
            .split(|c: char| !c.is_ascii_digit())
            .filter(|s| !s.is_empty())
            .filter_map(|s| s.parse::<u32>().ok());
        let major = nums.next()?;
        let minor = nums.next().unwrap_or(0);
        Some(Self { major, minor })
    }

    pub fn at_least(self, major: u32, minor: u32) -> bool {
        (self.major, self.minor) >= (major, minor)
    }
}

/// Echter VMware vSphere SOAP/XML + HttpNfcLease Client (Direkt-ESXi 6.0–9.0 und vCenter).
pub struct VmwareClient {
    config: VmwareConfig,
    sdk_url: Url,
    http: Client,
    vault: Arc<SecretVault>,
    session_cookie: RwLock<Option<String>>,
    service_instance: RwLock<ServiceContentRefs>,
    lease_progress: RwLock<HashMap<String, u8>>,
}

#[derive(Debug, Clone)]
struct ServiceContentRefs {
    session_manager: String,
    property_collector: String,
    view_manager: String,
    root_folder: String,
    about_version: Option<String>,
    about_build: Option<String>,
    api_version: Option<String>,
    api_type: Option<String>,
    full_name: Option<String>,
    instance_uuid: Option<String>,
}

impl Default for ServiceContentRefs {
    fn default() -> Self {
        Self {
            session_manager: "SessionManager".to_string(),
            property_collector: "propertyCollector".to_string(),
            view_manager: "ViewManager".to_string(),
            root_folder: "group-d1".to_string(),
            about_version: None,
            about_build: None,
            api_version: None,
            api_type: None,
            full_name: None,
            instance_uuid: None,
        }
    }
}

impl ServiceContentRefs {
    fn parsed_version(&self) -> Option<VsphereVersion> {
        self.api_version
            .as_deref()
            .and_then(VsphereVersion::parse)
            .or_else(|| {
                self.about_version
                    .as_deref()
                    .and_then(VsphereVersion::parse)
            })
    }

    fn soap_action(&self) -> String {
        if let Some(api_ver) = self.api_version.as_deref().filter(|s| !s.trim().is_empty()) {
            format!("\"urn:vim25/{}\"", api_ver.trim())
        } else if let Some(ver) = self
            .about_version
            .as_deref()
            .and_then(VsphereVersion::parse)
        {
            format!("\"urn:vim25/{}.{}\"", ver.major, ver.minor)
        } else {
            "\"urn:vim25/7.0\"".to_string()
        }
    }

    fn is_vcenter(&self) -> bool {
        self.api_type
            .as_deref()
            .map(|t| t.eq_ignore_ascii_case("VirtualCenter"))
            .unwrap_or(false)
    }
}

impl VmwareClient {
    pub fn new(config: VmwareConfig, vault: Arc<SecretVault>) -> Result<Self, RunnerError> {
        let mut allowed = config.allowed_hosts.clone();
        let base_url = Url::parse(&config.endpoint).map_err(|e| {
            RunnerError::Config(format!(
                "Ungueltiger VMware-Endpoint '{}': {e}",
                config.endpoint
            ))
        })?;
        if let Some(host) = base_url.host_str() {
            if !allowed.iter().any(|h| h.eq_ignore_ascii_case(host)) {
                allowed.push(host.to_string());
            }
        }
        let sdk_str = if config.endpoint.trim_end_matches('/').ends_with("/sdk") {
            config.endpoint.clone()
        } else {
            format!("{}/sdk", config.endpoint.trim_end_matches('/'))
        };
        let sdk_url = validate_outbound_url(&sdk_str, &allowed, config.allow_local_http)?;
        let http = config
            .tls_policy
            .build_http_client(Duration::from_secs(config.timeout_seconds.max(10)))?;

        let mut cfg = config;
        cfg.allowed_hosts = allowed;

        Ok(Self {
            config: cfg,
            sdk_url,
            http,
            vault,
            session_cookie: RwLock::new(None),
            service_instance: RwLock::new(ServiceContentRefs::default()),
            lease_progress: RwLock::new(HashMap::new()),
        })
    }

    /// Fuehrt SOAP `Logout` aus und leert das Session-Cookie.
    pub async fn logout(&self) -> Result<(), RunnerError> {
        let sm = self
            .service_instance
            .read()
            .expect("service_instance lock")
            .session_manager
            .clone();
        let body = format!(
            r#"<Logout xmlns="urn:vim25"><_this type="SessionManager">{}</_this></Logout>"#,
            xml_escape(&sm)
        );
        let _ = self.soap_call(&body, false).await;
        *self.session_cookie.write().expect("cookie lock") = None;
        Ok(())
    }

    async fn ensure_logged_in(&self) -> Result<(), RunnerError> {
        if self.session_cookie.read().expect("cookie lock").is_some() {
            return Ok(());
        }
        self.connect().await
    }

    async fn soap_call(
        &self,
        inner_body: &str,
        capture_cookie: bool,
    ) -> Result<String, RunnerError> {
        let soap_action = self
            .service_instance
            .read()
            .expect("service_instance lock")
            .soap_action();
        self.soap_call_with_action(inner_body, capture_cookie, &soap_action)
            .await
    }

    async fn soap_call_with_action(
        &self,
        inner_body: &str,
        capture_cookie: bool,
        soap_action: &str,
    ) -> Result<String, RunnerError> {
        validate_outbound_url(
            self.sdk_url.as_str(),
            &self.config.allowed_hosts,
            self.config.allow_local_http,
        )?;

        let envelope = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim25="urn:vim25">
  <soapenv:Body>{inner_body}</soapenv:Body>
</soapenv:Envelope>"#
        );

        let mut req = self
            .http
            .post(self.sdk_url.clone())
            .header("Content-Type", "text/xml; charset=utf-8")
            .header("SOAPAction", soap_action);

        if let Some(cookie) = self.session_cookie.read().expect("cookie lock").clone() {
            req = req.header("Cookie", cookie);
        }

        let resp = req.body(envelope).send().await.map_err(|e| {
            RunnerError::Provider(format!("VMware SOAP-Anfrage fehlgeschlagen: {e}"))
        })?;

        if resp.status().is_redirection() {
            let loc = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            validate_redirect_target(
                &self.sdk_url,
                loc,
                &self.config.allowed_hosts,
                self.config.allow_local_http,
            )?;
            return Err(RunnerError::coded(
                MIG_SEC_SSRF_BLOCKED,
                "Unerwarteter HTTP-Redirect bei VMware SOAP-Aufruf blockiert.",
                None,
                StatusCode::FORBIDDEN,
            ));
        }

        if capture_cookie {
            for val in resp.headers().get_all("set-cookie") {
                if let Ok(raw) = val.to_str() {
                    if let Some(first_part) = raw.split(';').next() {
                        if first_part.contains("vmware_soap_session") {
                            *self.session_cookie.write().expect("cookie lock") =
                                Some(first_part.trim().to_string());
                        }
                    }
                }
            }
        }

        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| RunnerError::Provider(format!("VMware SOAP-Antwort unlesbar: {e}")))?;

        check_soap_fault(&text)?;

        if !status.is_success() {
            return Err(RunnerError::Provider(format!(
                "VMware SOAP HTTP-Fehler {}",
                status.as_u16()
            )));
        }

        Ok(text)
    }

    fn resolve_moref<'a>(&self, vm_stable_id: &'a str) -> &'a str {
        vm_stable_id
            .rsplit_once(':')
            .map(|(_, moref)| moref)
            .unwrap_or(vm_stable_id)
    }

    /// Best-Effort Aufloesung von vCenter DistributedVirtualPortgroup-Keys zu lesbaren Namen.
    async fn resolve_dvs_portgroups(&self, sc: &ServiceContentRefs) -> HashMap<String, String> {
        let mut map = HashMap::new();
        let view_body = format!(
            r#"<CreateContainerView xmlns="urn:vim25">
  <_this type="ViewManager">{}</_this>
  <container type="Folder">{}</container>
  <type>DistributedVirtualPortgroup</type>
  <recursive>true</recursive>
</CreateContainerView>"#,
            xml_escape(&sc.view_manager),
            xml_escape(&sc.root_folder)
        );
        let Ok(view_xml) = self.soap_call(&view_body, false).await else {
            return map;
        };
        let Some(view_id) = extract_xml_tag_text(&view_xml, "returnval") else {
            return map;
        };

        let prop_body = format!(
            r#"<RetrievePropertiesEx xmlns="urn:vim25">
  <_this type="PropertyCollector">{}</_this>
  <specSet>
    <propSet>
      <type>DistributedVirtualPortgroup</type>
      <pathSet>key</pathSet>
      <pathSet>name</pathSet>
    </propSet>
    <objectSet>
      <obj type="ContainerView">{}</obj>
      <skip>true</skip>
      <selectSet xsi:type="TraversalSpec" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
        <name>traverseEntities</name>
        <type>ContainerView</type>
        <path>view</path>
        <skip>false</skip>
      </selectSet>
    </objectSet>
  </specSet>
  <options><maxObjects>500</maxObjects></options>
</RetrievePropertiesEx>"#,
            xml_escape(&sc.property_collector),
            xml_escape(&view_id)
        );

        if let Ok(mut response_xml) = self.soap_call(&prop_body, false).await {
            loop {
                for (k, v) in parse_dvs_portgroups(&response_xml) {
                    map.insert(k, v);
                }
                if let Some(token) = extract_xml_tag_text(&response_xml, "token") {
                    if token.trim().is_empty() {
                        break;
                    }
                    let cont_body = format!(
                        r#"<ContinueRetrievePropertiesEx xmlns="urn:vim25"><_this type="PropertyCollector">{}</_this><token>{}</token></ContinueRetrievePropertiesEx>"#,
                        xml_escape(&sc.property_collector),
                        xml_escape(&token)
                    );
                    match self.soap_call(&cont_body, false).await {
                        Ok(next_xml) => response_xml = next_xml,
                        Err(_) => break,
                    }
                } else {
                    break;
                }
            }
        }

        let destroy_body = format!(
            r#"<DestroyView xmlns="urn:vim25"><_this type="ContainerView">{}</_this></DestroyView>"#,
            xml_escape(&view_id)
        );
        let _ = self.soap_call(&destroy_body, false).await;
        map
    }
}

#[async_trait]
impl SourceInventory for VmwareClient {
    async fn connect(&self) -> Result<(), RunnerError> {
        // 1. RetrieveServiceContent mit universeller SOAPAction (funktioniert auf ESXi/vCenter 5.5–9.0+)
        let sc_body = r#"<RetrieveServiceContent xmlns="urn:vim25"><_this type="ServiceInstance">ServiceInstance</_this></RetrieveServiceContent>"#;
        let sc_xml = self
            .soap_call_with_action(sc_body, false, "\"urn:vim25/4.1\"")
            .await?;

        let mut refs = ServiceContentRefs::default();
        if let Some(v) = extract_xml_tag_text(&sc_xml, "sessionManager") {
            refs.session_manager = v;
        }
        if let Some(v) = extract_xml_tag_text(&sc_xml, "propertyCollector") {
            refs.property_collector = v;
        }
        if let Some(v) = extract_xml_tag_text(&sc_xml, "viewManager") {
            refs.view_manager = v;
        }
        if let Some(v) = extract_xml_tag_text(&sc_xml, "rootFolder") {
            refs.root_folder = v;
        }
        refs.about_version = extract_xml_tag_text(&sc_xml, "version");
        refs.about_build = extract_xml_tag_text(&sc_xml, "build");
        refs.api_version =
            extract_xml_tag_text(&sc_xml, "apiVersion").filter(|s| !s.trim().is_empty());
        refs.api_type = extract_xml_tag_text(&sc_xml, "apiType").filter(|s| !s.trim().is_empty());
        refs.full_name = extract_xml_tag_text(&sc_xml, "fullName").filter(|s| !s.trim().is_empty());
        refs.instance_uuid =
            extract_xml_tag_text(&sc_xml, "instanceUuid").filter(|s| !s.trim().is_empty());

        let session_manager = refs.session_manager.clone();
        *self
            .service_instance
            .write()
            .expect("service_instance lock") = refs;

        // 2. Zugangsdaten aus RAM-Vault lesen (niemals loggen!)
        let cred = self.vault.get_required(&self.config.connection_id)?;
        let (username, password) = match cred {
            StoredCredential::VmwareBasic { username, password } => (username, password),
            _ => {
                return Err(RunnerError::Config(format!(
                    "Verbindung '{}' enthaelt keine VMware-Zugangsdaten.",
                    self.config.connection_id
                )));
            }
        };

        let login_body = format!(
            r#"<Login xmlns="urn:vim25"><_this type="SessionManager">{}</_this><userName>{}</userName><password>{}</password></Login>"#,
            xml_escape(&session_manager),
            xml_escape(&username),
            xml_escape(password.as_str())
        );
        self.soap_call(&login_body, true).await?;
        Ok(())
    }

    async fn capabilities(&self) -> Result<SourceCapabilities, RunnerError> {
        self.ensure_logged_in().await?;
        let sc = self
            .service_instance
            .read()
            .expect("service_instance lock")
            .clone();
        let detected_provider = match sc.api_type.as_deref() {
            Some(t) if t.eq_ignore_ascii_case("VirtualCenter") => SourceProviderType::VmwareVcenter,
            Some(t) if t.eq_ignore_ascii_case("HostAgent") => SourceProviderType::VmwareEsxi,
            _ => self.config.provider_type,
        };
        Ok(SourceCapabilities {
            provider_type: detected_provider,
            version: sc.about_version.or(sc.full_name),
            build: sc.about_build,
            license_status: LicenseStatus::Unverified,
            supports_http_nfc_export: true,
            supports_cbt: false,
            supports_resume: false,
            unverified_capabilities: vec![
                "export_vm_license_runtime_check".to_string(),
                "http_nfc_throughput".to_string(),
            ],
        })
    }

    async fn inventory(&self) -> Result<Vec<VmPlan>, RunnerError> {
        self.ensure_logged_in().await?;
        let sc = self
            .service_instance
            .read()
            .expect("service_instance lock")
            .clone();

        let dvs_portgroups = if sc.is_vcenter() {
            self.resolve_dvs_portgroups(&sc).await
        } else {
            HashMap::new()
        };

        // 1. ContainerView ueber alle VirtualMachine-Objekte ab rootFolder erstellen
        let view_body = format!(
            r#"<CreateContainerView xmlns="urn:vim25">
  <_this type="ViewManager">{}</_this>
  <container type="Folder">{}</container>
  <type>VirtualMachine</type>
  <recursive>true</recursive>
</CreateContainerView>"#,
            xml_escape(&sc.view_manager),
            xml_escape(&sc.root_folder)
        );
        let view_xml = self.soap_call(&view_body, false).await?;
        let view_id = extract_xml_tag_text(&view_xml, "returnval").ok_or_else(|| {
            RunnerError::Provider(
                "CreateContainerView lieferte keine gueltige View-Referenz.".to_string(),
            )
        })?;

        let supports_secure_boot_prop = sc
            .parsed_version()
            .map(|v| v.at_least(6, 5))
            .unwrap_or(true);

        let build_retrieve_body = |include_extended: bool| -> String {
            let mut path_sets = String::from(
                r#"      <pathSet>name</pathSet>
      <pathSet>config.instanceUuid</pathSet>
      <pathSet>config.template</pathSet>
      <pathSet>runtime.powerState</pathSet>
      <pathSet>summary.guest.toolsRunningStatus</pathSet>
      <pathSet>config.hardware.memoryMB</pathSet>
      <pathSet>config.hardware.numCPU</pathSet>
      <pathSet>config.hardware.numCoresPerSocket</pathSet>
      <pathSet>config.firmware</pathSet>
      <pathSet>config.guestId</pathSet>
      <pathSet>config.guestFullName</pathSet>
      <pathSet>config.hardware.device</pathSet>
      <pathSet>snapshot</pathSet>"#,
            );
            if include_extended && supports_secure_boot_prop {
                path_sets
                    .push_str("\n      <pathSet>config.bootOptions.efiSecureBootEnabled</pathSet>");
            }
            format!(
                r#"<RetrievePropertiesEx xmlns="urn:vim25">
  <_this type="PropertyCollector">{}</_this>
  <specSet>
    <propSet>
      <type>VirtualMachine</type>
{path_sets}
    </propSet>
    <objectSet>
      <obj type="ContainerView">{}</obj>
      <skip>true</skip>
      <selectSet xsi:type="TraversalSpec" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
        <name>traverseEntities</name>
        <type>ContainerView</type>
        <path>view</path>
        <skip>false</skip>
      </selectSet>
    </objectSet>
  </specSet>
  <options><maxObjects>100</maxObjects></options>
</RetrievePropertiesEx>"#,
                xml_escape(&sc.property_collector),
                xml_escape(&view_id)
            )
        };

        let mut all_vms = Vec::new();
        let retrieve_result: Result<(), RunnerError> = async {
            let first_body = build_retrieve_body(true);
            let mut response_xml = match self.soap_call(&first_body, false).await {
                Ok(xml) => xml,
                Err(e) if e.to_string().contains("InvalidProperty") => {
                    // Fallback fuer sehr alte ESXi 6.0 / Custom-Builds ohne erweiterte Properties
                    let fallback_body = build_retrieve_body(false);
                    self.soap_call(&fallback_body, false).await?
                }
                Err(e) => return Err(e),
            };

            loop {
                let mut page_vms = parse_vmware_vm_objects(
                    &response_xml,
                    sc.instance_uuid.as_deref(),
                    &dvs_portgroups,
                );
                all_vms.append(&mut page_vms);

                if let Some(token) = extract_xml_tag_text(&response_xml, "token") {
                    if token.trim().is_empty() {
                        break;
                    }
                    let cont_body = format!(
                        r#"<ContinueRetrievePropertiesEx xmlns="urn:vim25"><_this type="PropertyCollector">{}</_this><token>{}</token></ContinueRetrievePropertiesEx>"#,
                        xml_escape(&sc.property_collector),
                        xml_escape(&token)
                    );
                    response_xml = self.soap_call(&cont_body, false).await?;
                } else {
                    break;
                }
            }
            Ok(())
        }
        .await;

        // ContainerView immer sauber aufraeumen
        let destroy_body = format!(
            r#"<DestroyView xmlns="urn:vim25"><_this type="ContainerView">{}</_this></DestroyView>"#,
            xml_escape(&view_id)
        );
        let _ = self.soap_call(&destroy_body, false).await;

        retrieve_result?;
        Ok(all_vms)
    }

    async fn inspect_vm(&self, vm_stable_id: &str) -> Result<VmPlan, RunnerError> {
        let list = self.inventory().await?;
        list.into_iter()
            .find(|v| {
                v.stable_id == vm_stable_id
                    || v.moref.as_deref() == Some(self.resolve_moref(vm_stable_id))
            })
            .ok_or_else(|| {
                RunnerError::NotFound(format!("VMware-VM '{vm_stable_id}' nicht gefunden."))
            })
    }

    async fn inspect_disk(
        &self,
        vm_stable_id: &str,
        device_key: &str,
    ) -> Result<SourceDisk, RunnerError> {
        let vm = self.inspect_vm(vm_stable_id).await?;
        vm.disks
            .into_iter()
            .find(|d| d.device_key == device_key)
            .ok_or_else(|| {
                RunnerError::NotFound(format!(
                    "Disk '{device_key}' auf VM '{vm_stable_id}' nicht gefunden."
                ))
            })
    }

    async fn power_state(&self, vm_stable_id: &str) -> Result<PowerState, RunnerError> {
        self.ensure_logged_in().await?;
        let sc = self
            .service_instance
            .read()
            .expect("service_instance lock")
            .clone();
        let moref = self.resolve_moref(vm_stable_id);
        let body = format!(
            r#"<RetrievePropertiesEx xmlns="urn:vim25">
  <_this type="PropertyCollector">{}</_this>
  <specSet>
    <propSet><type>VirtualMachine</type><pathSet>runtime.powerState</pathSet></propSet>
    <objectSet><obj type="VirtualMachine">{}</obj></objectSet>
  </specSet>
  <options/>
</RetrievePropertiesEx>"#,
            xml_escape(&sc.property_collector),
            xml_escape(moref)
        );
        let xml = self.soap_call(&body, false).await?;
        let state_str = extract_xml_tag_text(&xml, "val").unwrap_or_default();
        Ok(parse_power_state(&state_str))
    }
}

#[async_trait]
impl SourceControl for VmwareClient {
    async fn graceful_shutdown(&self, vm_stable_id: &str) -> Result<(), RunnerError> {
        self.ensure_logged_in().await?;
        let moref = self.resolve_moref(vm_stable_id);
        let body = format!(
            r#"<ShutdownGuest xmlns="urn:vim25"><_this type="VirtualMachine">{}</_this></ShutdownGuest>"#,
            xml_escape(moref)
        );
        self.soap_call(&body, false).await?;
        Ok(())
    }

    async fn start(&self, vm_stable_id: &str) -> Result<(), RunnerError> {
        self.ensure_logged_in().await?;
        let moref = self.resolve_moref(vm_stable_id);
        let body = format!(
            r#"<PowerOnVM_Task xmlns="urn:vim25"><_this type="VirtualMachine">{}</_this></PowerOnVM_Task>"#,
            xml_escape(moref)
        );
        self.soap_call(&body, false).await?;
        Ok(())
    }

    async fn hard_poweroff(
        &self,
        vm_stable_id: &str,
        explicit_approval: bool,
    ) -> Result<(), RunnerError> {
        if !explicit_approval {
            return Err(RunnerError::coded(
                MIG_SRC_HARD_POWEROFF_UNAPPROVED,
                "Harter Power-Off (PowerOffVM_Task) erfordert eine explizite Operator-Freigabe.",
                Some("ShutdownGuest ueber VMware Tools bevorzugen oder Freigabe explizit bestaetigen.".into()),
                StatusCode::FORBIDDEN,
            ));
        }
        self.ensure_logged_in().await?;
        let moref = self.resolve_moref(vm_stable_id);
        let body = format!(
            r#"<PowerOffVM_Task xmlns="urn:vim25"><_this type="VirtualMachine">{}</_this></PowerOffVM_Task>"#,
            xml_escape(moref)
        );
        self.soap_call(&body, false).await?;
        Ok(())
    }
}

#[async_trait]
impl SourceExport for VmwareClient {
    async fn prepare_export(&self, vm_stable_id: &str) -> Result<ExportLease, RunnerError> {
        self.ensure_logged_in().await?;
        let moref = self.resolve_moref(vm_stable_id);
        let export_body = format!(
            r#"<ExportVm xmlns="urn:vim25"><_this type="VirtualMachine">{}</_this></ExportVm>"#,
            xml_escape(moref)
        );
        let export_xml = self.soap_call(&export_body, false).await?;
        let lease_id = extract_xml_tag_text(&export_xml, "returnval").ok_or_else(|| {
            RunnerError::Provider(
                "ExportVm lieferte keine gueltige HttpNfcLease-Referenz.".to_string(),
            )
        })?;

        let sc = self
            .service_instance
            .read()
            .expect("service_instance lock")
            .clone();

        // Polling bis HttpNfcLease `state == ready` (bis zu 30s fuer reales ESXi/vCenter)
        for _attempt in 0..60 {
            let poll_body = format!(
                r#"<RetrievePropertiesEx xmlns="urn:vim25">
  <_this type="PropertyCollector">{}</_this>
  <specSet>
    <propSet><type>HttpNfcLease</type><pathSet>state</pathSet><pathSet>info</pathSet><pathSet>error</pathSet></propSet>
    <objectSet><obj type="HttpNfcLease">{}</obj></objectSet>
  </specSet>
  <options/>
</RetrievePropertiesEx>"#,
                xml_escape(&sc.property_collector),
                xml_escape(&lease_id)
            );
            let poll_xml = self.soap_call(&poll_body, false).await?;
            let state = extract_lease_state(&poll_xml).unwrap_or_default();

            if state.eq_ignore_ascii_case("ready") {
                let raw_disks = parse_nfc_device_urls(&poll_xml);
                let mut validated_disks = Vec::with_capacity(raw_disks.len());
                for mut d in raw_disks {
                    // Host-Platzhalter `*` in ESXi/vCenter Device-URLs durch bekannten SDK-Host ersetzen
                    if d.url.contains("://*") {
                        if let Some(sdk_host) = self.sdk_url.host_str() {
                            if let Some(port) = self.sdk_url.port() {
                                if d.url.contains("://*/") {
                                    d.url = d.url.replacen(
                                        "://*/",
                                        &format!("://{sdk_host}:{port}/"),
                                        1,
                                    );
                                } else {
                                    d.url = d.url.replacen("://*", &format!("://{sdk_host}"), 1);
                                }
                            } else {
                                d.url = d.url.replacen("://*", &format!("://{sdk_host}"), 1);
                            }
                        }
                    }
                    // STRIKTE SSRF-Pruefung fuer jede gelieferte Device-URL!
                    if let Err(err) = validate_outbound_url(
                        &d.url,
                        &self.config.allowed_hosts,
                        self.config.allow_local_http,
                    ) {
                        if sc.is_vcenter() {
                            return Err(RunnerError::coded(
                                MIG_SEC_SSRF_BLOCKED,
                                format!(
                                    "vCenter HttpNfcLease liefert ESXi-Daten-URL '{}', deren Host nicht in --source-allowed-hosts freigegeben ist.",
                                    d.url
                                ),
                                Some(
                                    "ESXi-Hostnamen/IPs explizit in --source-allowed-hosts und ggf. deren SHA-256-Zertifikate kommagetrennt in --source-tls-sha256 freigeben."
                                        .into(),
                                ),
                                StatusCode::FORBIDDEN,
                            ));
                        }
                        return Err(err);
                    }
                    validated_disks.push(d);
                }
                return Ok(ExportLease {
                    lease_id,
                    vm_stable_id: vm_stable_id.to_string(),
                    disks: validated_disks,
                    supports_resume: false,
                });
            } else if state.eq_ignore_ascii_case("error") {
                check_soap_fault(&poll_xml)?;
                return Err(RunnerError::Provider(format!(
                    "HttpNfcLease '{lease_id}' meldete Fehlerstatus."
                )));
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }

        Err(RunnerError::coded(
            MIG_SRC_LEASE_EXPIRED,
            format!("HttpNfcLease '{lease_id}' erreichte Status 'ready' nicht rechtzeitig."),
            Some("vSphere-Tasks pruefen und Export erneut anstossen.".into()),
            StatusCode::GATEWAY_TIMEOUT,
        ))
    }

    async fn open_disk_stream(
        &self,
        _lease: &ExportLease,
        disk: &ExportDiskDescriptor,
    ) -> Result<DiskByteStream, RunnerError> {
        let url = validate_outbound_url(
            &disk.url,
            &self.config.allowed_hosts,
            self.config.allow_local_http,
        )?;

        let mut req = self.http.get(url.clone());
        if let Some(cookie) = self.session_cookie.read().expect("cookie lock").clone() {
            req = req.header("Cookie", cookie);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| RunnerError::Provider(format!("NFC Disk-Download fehlgeschlagen: {e}")))?;

        if resp.status().is_redirection() {
            let loc = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            // Cross-Host-Redirects werden blockiert; auch Same-Host-Redirects sind fuer NFC-Streams unzulaessig.
            validate_redirect_target(
                &url,
                loc,
                &self.config.allowed_hosts,
                self.config.allow_local_http,
            )?;
            return Err(RunnerError::coded(
                MIG_SEC_SSRF_BLOCKED,
                "Redirect waehrend HttpNfcLease-Download blockiert.",
                None,
                StatusCode::FORBIDDEN,
            ));
        }

        if resp.status() == StatusCode::UNAUTHORIZED || resp.status() == StatusCode::GONE {
            return Err(RunnerError::coded(
                MIG_SRC_LEASE_EXPIRED,
                format!(
                    "HttpNfcLease oder Session abgelaufen (HTTP {}).",
                    resp.status().as_u16()
                ),
                Some("Erneut anmelden und Export sauber neu starten.".into()),
                StatusCode::GONE,
            ));
        }

        if !resp.status().is_success() {
            return Err(RunnerError::Provider(format!(
                "NFC Disk-Download lieferte HTTP {}.",
                resp.status().as_u16()
            )));
        }

        let stream = resp
            .bytes_stream()
            .map_err(|e| RunnerError::Provider(format!("Fehler im NFC-Datenstrom: {e}")));
        Ok(Box::pin(stream))
    }

    async fn heartbeat(&self, lease: &ExportLease, percent: u8) -> Result<(), RunnerError> {
        let clamped = {
            let mut progress = self
                .lease_progress
                .write()
                .unwrap_or_else(|e| e.into_inner());
            let prev = progress.get(&lease.lease_id).copied().unwrap_or(0);
            let next = percent.min(99).max(prev);
            progress.insert(lease.lease_id.clone(), next);
            next
        };
        let body = format!(
            r#"<HttpNfcLeaseProgress xmlns="urn:vim25"><_this type="HttpNfcLease">{}</_this><percent>{clamped}</percent></HttpNfcLeaseProgress>"#,
            xml_escape(&lease.lease_id)
        );
        self.soap_call(&body, false).await?;
        Ok(())
    }

    async fn finish(&self, lease: &ExportLease) -> Result<(), RunnerError> {
        self.lease_progress
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&lease.lease_id);
        let body = format!(
            r#"<HttpNfcLeaseComplete xmlns="urn:vim25"><_this type="HttpNfcLease">{}</_this></HttpNfcLeaseComplete>"#,
            xml_escape(&lease.lease_id)
        );
        self.soap_call(&body, false).await?;
        Ok(())
    }

    async fn abort(&self, lease: &ExportLease, reason: &str) -> Result<(), RunnerError> {
        self.lease_progress
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&lease.lease_id);
        let body = format!(
            r#"<HttpNfcLeaseAbort xmlns="urn:vim25"><_this type="HttpNfcLease">{}</_this><fault><localizedMessage>{}</localizedMessage></fault></HttpNfcLeaseAbort>"#,
            xml_escape(&lease.lease_id),
            xml_escape(reason)
        );
        let _ = self.soap_call(&body, false).await;
        Ok(())
    }

    fn supports_resume(&self) -> bool {
        false
    }
}

// ============================================================================
// XML Hilfsfunktionen (quick-xml)
// ============================================================================

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn check_soap_fault(xml: &str) -> Result<(), RunnerError> {
    if !xml.contains("Fault")
        && !xml.contains("RestrictedVersion")
        && !xml.contains("NotAuthenticated")
    {
        return Ok(());
    }
    if xml.contains("RestrictedVersion") || xml.contains("NoPermission") {
        return Err(RunnerError::coded(
            MIG_SRC_LICENSE_EXPORT_DENIED,
            "vSphere/ESXi verweigert Export-API aufgrund der Lizenz oder fehlender Berechtigung (RestrictedVersion/NoPermission).",
            Some("Lizenz pruefen (Free ESXi unterstuetzt keinen ExportVm) oder dokumentierten OVF/VMX-Exportpfad verwenden.".into()),
            StatusCode::FORBIDDEN,
        ));
    }
    if xml.contains("NotAuthenticated") || xml.contains("InvalidLogin") {
        return Err(RunnerError::Unauthorized(
            "VMware-Sitzung ist abgelaufen oder Zugangsdaten sind ungueltig (NotAuthenticated/InvalidLogin)."
                .to_string(),
        ));
    }
    if xml.contains("Timedout") || xml.contains("LeaseExpired") {
        return Err(RunnerError::coded(
            MIG_SRC_LEASE_EXPIRED,
            "VMware HttpNfcLease ist abgelaufen.",
            Some("Export sauber neu starten.".into()),
            StatusCode::GONE,
        ));
    }
    if xml.contains("<faultstring>") || xml.contains(":Fault>") {
        let msg = extract_xml_tag_text(xml, "faultstring")
            .unwrap_or_else(|| "Unbekannter VMware SOAP-Fehler".to_string());
        return Err(RunnerError::Provider(format!("VMware SOAP-Fault: {msg}")));
    }
    Ok(())
}

fn local_name(bytes: &[u8]) -> String {
    let s = String::from_utf8_lossy(bytes);
    s.rsplit(':').next().unwrap_or(&s).to_string()
}

fn extract_xml_tag_text(xml: &str, target_local: &str) -> Option<String> {
    let mut reader = Reader::from_str(xml);
    let mut buf = Vec::new();
    let mut inside = false;
    let mut text = String::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                if local_name(e.name().as_ref()) == target_local {
                    inside = true;
                    text.clear();
                }
            }
            Ok(Event::Text(e)) if inside => {
                if let Ok(t) = e.unescape() {
                    text.push_str(&t);
                }
            }
            Ok(Event::End(e)) if inside => {
                if local_name(e.name().as_ref()) == target_local {
                    return Some(text.trim().to_string());
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    None
}

fn extract_lease_state(xml: &str) -> Option<String> {
    let mut reader = Reader::from_str(xml);
    let mut buf = Vec::new();
    let mut current_tag = String::new();
    let mut prop_name = String::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                current_tag = local_name(e.name().as_ref());
            }
            Ok(Event::Text(e)) => {
                if let Ok(t) = e.unescape() {
                    let trimmed = t.trim();
                    if current_tag == "name" {
                        prop_name = trimmed.to_string();
                    } else if ((current_tag == "val" && prop_name == "state")
                        || current_tag == "state")
                        && !trimmed.is_empty()
                    {
                        return Some(trimmed.to_string());
                    }
                }
            }
            Ok(Event::End(_)) => current_tag.clear(),
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    None
}

fn parse_nfc_device_urls(xml: &str) -> Vec<ExportDiskDescriptor> {
    let mut reader = Reader::from_str(xml);
    let mut buf = Vec::new();
    let mut in_device_url = false;
    let mut current_tag = String::new();
    let mut key = String::new();
    let mut url = String::new();
    let mut target_id = String::new();
    let mut ssl_thumbprint: Option<String> = None;
    let mut file_size: Option<u64> = None;
    let mut is_disk: Option<bool> = None;
    let mut disks = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let name = local_name(e.name().as_ref());
                if name == "deviceUrl" {
                    in_device_url = true;
                    key.clear();
                    url.clear();
                    target_id.clear();
                    ssl_thumbprint = None;
                    file_size = None;
                    is_disk = None;
                } else if in_device_url {
                    current_tag = name;
                }
            }
            Ok(Event::Text(e)) if in_device_url => {
                if let Ok(t) = e.unescape() {
                    let val = t.trim();
                    match current_tag.as_str() {
                        "key" => key = val.to_string(),
                        "url" => url = val.to_string(),
                        "targetId" => target_id = val.to_string(),
                        "sslThumbprint" if !val.is_empty() => {
                            ssl_thumbprint = Some(val.to_string())
                        }
                        "fileSize" => file_size = val.parse::<u64>().ok(),
                        "disk" => is_disk = Some(val.eq_ignore_ascii_case("true")),
                        _ => {}
                    }
                }
            }
            Ok(Event::End(e)) => {
                let name = local_name(e.name().as_ref());
                if name == "deviceUrl" && in_device_url {
                    in_device_url = false;
                    let url_lower = url.to_ascii_lowercase();
                    let target_lower = target_id.to_ascii_lowercase();
                    let include_as_disk = match is_disk {
                        Some(true) => true,
                        Some(false) => false,
                        None => {
                            !url_lower.ends_with(".nvram")
                                && !url_lower.ends_with(".iso")
                                && !target_lower.ends_with(".nvram")
                                && !target_lower.ends_with(".iso")
                        }
                    };
                    if !url.is_empty() && include_as_disk {
                        let idx = disks.len();
                        let file_name = if !target_id.is_empty() {
                            target_id.clone()
                        } else if let Some(seg) = url.rsplit('/').next().filter(|s| !s.is_empty()) {
                            seg.to_string()
                        } else {
                            format!("disk-{idx}.vmdk")
                        };
                        let device_key = if !key.is_empty() {
                            key.clone()
                        } else {
                            format!("scsi0:{idx}")
                        };
                        disks.push(ExportDiskDescriptor {
                            device_key,
                            file_name,
                            url: url.clone(),
                            expected_bytes: file_size,
                            ssl_thumbprint: ssl_thumbprint.clone(),
                        });
                    }
                }
                current_tag.clear();
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    disks
}

fn parse_dvs_portgroups(xml: &str) -> HashMap<String, String> {
    let mut reader = Reader::from_str(xml);
    let mut buf = Vec::new();
    let mut in_obj = false;
    let mut prop_depth: usize = 0;
    let mut current_tag = String::new();
    let mut prop_name = String::new();
    let mut pg_key = String::new();
    let mut pg_name = String::new();
    let mut out = HashMap::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let name = local_name(e.name().as_ref());
                if name == "objects" {
                    in_obj = true;
                    prop_depth = 0;
                    prop_name.clear();
                    pg_key.clear();
                    pg_name.clear();
                } else if in_obj {
                    prop_depth += 1;
                    current_tag = name;
                }
            }
            Ok(Event::Text(e)) if in_obj => {
                if let Ok(t) = e.unescape() {
                    let val = t.trim();
                    if !val.is_empty() {
                        match current_tag.as_str() {
                            "name" if prop_depth == 2 => prop_name = val.to_string(),
                            "val" if prop_depth == 2 => match prop_name.as_str() {
                                "key" => pg_key = val.to_string(),
                                "name" => pg_name = val.to_string(),
                                _ => {}
                            },
                            _ => {}
                        }
                    }
                }
            }
            Ok(Event::End(e)) => {
                let name = local_name(e.name().as_ref());
                if name == "objects" && in_obj {
                    in_obj = false;
                    if !pg_key.is_empty() && !pg_name.is_empty() {
                        out.insert(pg_key.clone(), pg_name.clone());
                    }
                } else if in_obj {
                    prop_depth = prop_depth.saturating_sub(1);
                    if prop_depth == 0 {
                        prop_name.clear();
                    }
                }
                current_tag.clear();
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    out
}

fn extract_xsi_type(e: &quick_xml::events::BytesStart<'_>) -> Option<String> {
    for attr in e.attributes().flatten() {
        let key = local_name(attr.key.as_ref());
        if key == "type" {
            if let Ok(val) = attr.unescape_value() {
                let t = val.rsplit(':').next().unwrap_or(val.as_ref());
                return Some(t.to_string());
            }
        }
    }
    None
}

fn extract_datastore_from_vmdk_path(file_name: &str) -> Option<String> {
    let trimmed = file_name.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let ds = rest[..end].trim();
            if !ds.is_empty() {
                return Some(ds.to_string());
            }
        }
    }
    None
}

fn classify_disk_controller(xsi_type: &str) -> Option<DiskControllerType> {
    match xsi_type {
        "ParaVirtualSCSIController" => Some(DiskControllerType::ScsiPvscsi),
        "VirtualLsiLogicSASController" => Some(DiskControllerType::ScsiLsisas),
        "VirtualLsiLogicController" | "VirtualBusLogicController" => {
            Some(DiskControllerType::ScsiLsilogic)
        }
        "VirtualNVMEController" => Some(DiskControllerType::Nvme),
        "VirtualAHCIController" => Some(DiskControllerType::Sata),
        "VirtualIDEController" => Some(DiskControllerType::Ide),
        _ => None,
    }
}

struct ParsedRawDisk {
    disk: SourceDisk,
    controller_key: Option<i32>,
}

fn parse_vmware_vm_objects(
    xml: &str,
    instance_uuid: Option<&str>,
    dvs_portgroups: &HashMap<String, String>,
) -> Vec<VmPlan> {
    let mut reader = Reader::from_str(xml);
    let mut buf = Vec::new();
    let mut in_obj = false;
    let mut prop_depth: usize = 0;
    let mut current_tag = String::new();
    let mut prop_name = String::new();

    let mut moref = String::new();
    let mut vm_name = String::new();
    let mut vm_uuid: Option<String> = None;
    let mut is_template = false;
    let mut power_state = PowerState::Unknown;
    let mut tools_status = VmwareToolsStatus::Unknown;
    let mut memory_mb: Option<u64> = None;
    let mut num_cpu: Option<u32> = None;
    let mut num_cores_per_socket: Option<u32> = None;
    let mut firmware = FirmwareType::Unknown;
    let mut secure_boot: Option<bool> = None;
    let mut guest_id: Option<String> = None;
    let mut guest_os: Option<String> = None;
    let mut has_snapshots: Option<bool> = None;

    // Hardware-Device-Parsing (Controllers, VirtualDisk, VirtualEthernetCard, TPM, Passthrough)
    let mut has_hardware_devices = false;
    let mut controllers: HashMap<i32, (DiskControllerType, u32)> = HashMap::new();
    let mut parsed_disks: Vec<ParsedRawDisk> = Vec::new();
    let mut parsed_nics: Vec<SourceNic> = Vec::new();
    let mut in_device_depth: Option<usize> = None;
    let mut dev_xsi_type = String::new();
    let mut dev_backing_xsi_type = String::new();
    let mut dev_key = String::new();
    let mut dev_label = String::new();
    let mut dev_controller_key: Option<i32> = None;
    let mut dev_bus_number: Option<u32> = None;
    let mut dev_unit_number: Option<u32> = None;
    let mut dev_capacity_bytes: Option<u64> = None;
    let mut dev_capacity_kb: Option<u64> = None;
    let mut dev_file_name = String::new();
    let mut dev_thin: Option<bool> = None;
    let mut dev_sharing = String::new();
    let mut dev_mac = String::new();
    let mut dev_net_name = String::new();
    let mut dev_dvs_portgroup_key = String::new();
    let mut dev_connected: Option<bool> = None;
    let mut has_iso_attached: Option<bool> = None;
    let mut tpm_present: Option<bool> = None;
    let mut has_usb_passthrough: Option<bool> = None;
    let mut has_pci_passthrough: Option<bool> = None;
    let mut has_vgpu: Option<bool> = None;

    let mut vms = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let name = local_name(e.name().as_ref());
                if name == "objects" {
                    in_obj = true;
                    prop_depth = 0;
                    prop_name.clear();
                    moref.clear();
                    vm_name.clear();
                    vm_uuid = None;
                    is_template = false;
                    power_state = PowerState::Unknown;
                    tools_status = VmwareToolsStatus::Unknown;
                    memory_mb = None;
                    num_cpu = None;
                    num_cores_per_socket = None;
                    firmware = FirmwareType::Unknown;
                    secure_boot = None;
                    guest_id = None;
                    guest_os = None;
                    has_snapshots = None;
                    has_hardware_devices = false;
                    controllers.clear();
                    parsed_disks.clear();
                    parsed_nics.clear();
                    in_device_depth = None;
                    has_iso_attached = None;
                    tpm_present = None;
                    has_usb_passthrough = None;
                    has_pci_passthrough = None;
                    has_vgpu = None;
                } else if in_obj {
                    prop_depth += 1;
                    if prop_name == "snapshot" && name == "rootSnapshotList" {
                        has_snapshots = Some(true);
                    } else if prop_name == "config.hardware.device" && name == "VirtualDevice" {
                        has_hardware_devices = true;
                        in_device_depth = Some(prop_depth);
                        dev_xsi_type = extract_xsi_type(&e).unwrap_or_default();
                        dev_backing_xsi_type.clear();
                        dev_key.clear();
                        dev_label.clear();
                        dev_controller_key = None;
                        dev_bus_number = None;
                        dev_unit_number = None;
                        dev_capacity_bytes = None;
                        dev_capacity_kb = None;
                        dev_file_name.clear();
                        dev_thin = None;
                        dev_sharing.clear();
                        dev_mac.clear();
                        dev_net_name.clear();
                        dev_dvs_portgroup_key.clear();
                        dev_connected = None;
                    } else if in_device_depth.is_some() && name == "backing" {
                        dev_backing_xsi_type = extract_xsi_type(&e).unwrap_or_default();
                    }
                    current_tag = name;
                }
            }
            Ok(Event::Text(e)) if in_obj => {
                if let Ok(t) = e.unescape() {
                    let val = t.trim();
                    if val.is_empty() {
                        buf.clear();
                        continue;
                    }
                    if in_device_depth.is_some() {
                        match current_tag.as_str() {
                            "key" if dev_key.is_empty() => dev_key = val.to_string(),
                            "label" if dev_label.is_empty() => dev_label = val.to_string(),
                            "controllerKey" => dev_controller_key = val.parse().ok(),
                            "busNumber" => dev_bus_number = val.parse().ok(),
                            "unitNumber" => dev_unit_number = val.parse().ok(),
                            "capacityInBytes" => dev_capacity_bytes = val.parse().ok(),
                            "capacityInKB" => dev_capacity_kb = val.parse().ok(),
                            "fileName" => dev_file_name = val.to_string(),
                            "thinProvisioned" => dev_thin = Some(val.eq_ignore_ascii_case("true")),
                            "sharing" => dev_sharing = val.to_string(),
                            "macAddress" => dev_mac = val.to_string(),
                            "deviceName" => dev_net_name = val.to_string(),
                            "portgroupKey" => dev_dvs_portgroup_key = val.to_string(),
                            "connected" => dev_connected = Some(val.eq_ignore_ascii_case("true")),
                            _ => {}
                        }
                    } else {
                        match current_tag.as_str() {
                            "obj" if prop_depth == 1 => moref = val.to_string(),
                            "name" if prop_depth == 2 => prop_name = val.to_string(),
                            "val" if prop_depth == 2 => match prop_name.as_str() {
                                "name" => vm_name = val.to_string(),
                                "config.instanceUuid" => vm_uuid = Some(val.to_string()),
                                "config.template" => {
                                    is_template = val.eq_ignore_ascii_case("true");
                                }
                                "runtime.powerState" => power_state = parse_power_state(val),
                                "summary.guest.toolsRunningStatus" | "guest.toolsRunningStatus" => {
                                    tools_status = match val {
                                        "guestToolsRunning" => VmwareToolsStatus::Running,
                                        "guestToolsNotRunning" => VmwareToolsStatus::NotRunning,
                                        _ => VmwareToolsStatus::Unknown,
                                    }
                                }
                                "config.hardware.memoryMB" => memory_mb = val.parse().ok(),
                                "config.hardware.numCPU" => num_cpu = val.parse().ok(),
                                "config.hardware.numCoresPerSocket" => {
                                    num_cores_per_socket = val.parse().ok()
                                }
                                "config.firmware" => {
                                    firmware = if val.eq_ignore_ascii_case("efi") {
                                        FirmwareType::Uefi
                                    } else if val.eq_ignore_ascii_case("bios") {
                                        FirmwareType::Bios
                                    } else {
                                        FirmwareType::Unknown
                                    }
                                }
                                "config.bootOptions.efiSecureBootEnabled" => {
                                    secure_boot = Some(val.eq_ignore_ascii_case("true"));
                                }
                                "config.guestId" => guest_id = Some(val.to_string()),
                                "config.guestFullName" => guest_os = Some(val.to_string()),
                                _ => {}
                            },
                            _ => {}
                        }
                    }
                }
            }
            Ok(Event::End(e)) => {
                let name = local_name(e.name().as_ref());
                if name == "objects" && in_obj {
                    in_obj = false;
                    // VM-Templates ueberspringen (keine regulaeren VMs)
                    if !moref.is_empty() && !is_template {
                        let stable_id = match instance_uuid {
                            Some(iu) => format!("{iu}:{moref}"),
                            None => moref.clone(),
                        };
                        let os_family = infer_os_family(guest_os.as_deref(), guest_id.as_deref());
                        let (cpu_sockets, cores_per_sock) = match (num_cpu, num_cores_per_socket) {
                            (Some(total), Some(cps)) if cps > 0 && total >= cps => {
                                (Some((total / cps).max(1)), Some(cps))
                            }
                            (Some(total), _) => (Some(1), Some(total.max(1))),
                            _ => (Some(1), None),
                        };

                        let disks = if has_hardware_devices {
                            parsed_disks
                                .iter()
                                .map(|raw| {
                                    let mut d = raw.disk.clone();
                                    if let Some(ck) = raw.controller_key {
                                        if let Some((ctype, bus)) = controllers.get(&ck) {
                                            d.controller_type = *ctype;
                                            d.controller_bus = Some(*bus);
                                        }
                                    }
                                    d
                                })
                                .collect()
                        } else {
                            vec![SourceDisk {
                                device_key: "scsi0:0".to_string(),
                                label: Some("Hard disk 1".to_string()),
                                datastore_id: None,
                                datastore_name: None,
                                controller_type: DiskControllerType::Unknown,
                                controller_bus: Some(0),
                                unit_number: Some(0),
                                virtual_size_bytes: None,
                                size_gb: None,
                                used_bytes: None,
                                thin_provisioned: None,
                                rdm: false,
                                shared: false,
                                multiwriter: false,
                                external_backing: None,
                            }]
                        };

                        let nics = if has_hardware_devices {
                            parsed_nics.clone()
                        } else {
                            vec![SourceNic {
                                device_key: "ethernet0".to_string(),
                                label: Some("Network adapter 1".to_string()),
                                adapter_type: None,
                                mac_address: None,
                                network_id: None,
                                network_name: None,
                                vlan_mode: VlanMode::Unknown,
                                vlan_id: None,
                                connected: None,
                                ip_addresses: Vec::new(),
                            }]
                        };

                        vms.push(VmPlan {
                            stable_id,
                            vcenter_instance_uuid: instance_uuid.map(String::from),
                            moref: Some(moref.clone()),
                            vm_uuid: vm_uuid.clone(),
                            name: if vm_name.is_empty() {
                                moref.clone()
                            } else {
                                vm_name.clone()
                            },
                            selected: true,
                            datacenter_id: None,
                            cluster_id: None,
                            host_id: None,
                            resource_pool: None,
                            tags: Vec::new(),
                            power_state,
                            vmware_tools_status: tools_status,
                            guest_os: guest_os.clone().or_else(|| guest_id.clone()),
                            guest_os_family: os_family,
                            cpu_sockets,
                            cpu_cores_per_socket: cores_per_sock,
                            numa_nodes: None,
                            memory_bytes: memory_mb.map(|mb| mb.saturating_mul(1024 * 1024)),
                            memory_mb,
                            firmware,
                            secure_boot,
                            tpm_present,
                            encrypted: None,
                            bitlocker_detected: None,
                            has_snapshots,
                            snapshot_count: None,
                            snapshot_total_bytes: None,
                            has_iso_attached,
                            omit_iso_on_target: false,
                            has_usb_passthrough,
                            has_pci_passthrough,
                            has_vgpu,
                            ha_automation_active: None,
                            special_workload: Default::default(),
                            disks,
                            nics,
                            target_config: VmTargetConfig::default(),
                        });
                    }
                } else if in_obj {
                    if in_device_depth == Some(prop_depth) && name == "VirtualDevice" {
                        in_device_depth = None;
                        if let Some(ctrl_type) = classify_disk_controller(&dev_xsi_type) {
                            if let Ok(k) = dev_key.parse::<i32>() {
                                controllers.insert(k, (ctrl_type, dev_bus_number.unwrap_or(0)));
                            }
                        } else if dev_xsi_type == "VirtualDisk" {
                            let bytes = dev_capacity_bytes
                                .or_else(|| dev_capacity_kb.map(|kb| kb.saturating_mul(1024)));
                            let ds = extract_datastore_from_vmdk_path(&dev_file_name);
                            let idx = parsed_disks.len();
                            let is_rdm = dev_backing_xsi_type.contains("RawDisk");
                            let is_multiwriter =
                                dev_sharing.eq_ignore_ascii_case("sharingMultiWriter");
                            parsed_disks.push(ParsedRawDisk {
                                disk: SourceDisk {
                                    device_key: if dev_key.is_empty() {
                                        format!("disk-{idx}")
                                    } else {
                                        dev_key.clone()
                                    },
                                    label: if dev_label.is_empty() {
                                        None
                                    } else {
                                        Some(dev_label.clone())
                                    },
                                    datastore_id: ds.clone(),
                                    datastore_name: ds,
                                    controller_type: DiskControllerType::Unknown,
                                    controller_bus: Some(0),
                                    unit_number: dev_unit_number,
                                    virtual_size_bytes: bytes,
                                    size_gb: bytes.map(|b| (b as f64) / (1024.0 * 1024.0 * 1024.0)),
                                    used_bytes: None,
                                    thin_provisioned: dev_thin,
                                    rdm: is_rdm,
                                    shared: is_multiwriter,
                                    multiwriter: is_multiwriter,
                                    external_backing: if is_rdm {
                                        Some(dev_backing_xsi_type.clone())
                                    } else {
                                        None
                                    },
                                },
                                controller_key: dev_controller_key,
                            });
                        } else if dev_xsi_type.contains("Vmxnet")
                            || dev_xsi_type.contains("E1000")
                            || dev_xsi_type.contains("PCNet")
                            || dev_xsi_type.contains("EthernetCard")
                        {
                            let idx = parsed_nics.len();
                            let (net_id, net_name) = if !dev_net_name.is_empty() {
                                (Some(dev_net_name.clone()), Some(dev_net_name.clone()))
                            } else if !dev_dvs_portgroup_key.is_empty() {
                                let resolved = dvs_portgroups
                                    .get(&dev_dvs_portgroup_key)
                                    .cloned()
                                    .unwrap_or_else(|| dev_dvs_portgroup_key.clone());
                                (Some(dev_dvs_portgroup_key.clone()), Some(resolved))
                            } else {
                                (None, None)
                            };
                            parsed_nics.push(SourceNic {
                                device_key: if dev_key.is_empty() {
                                    format!("ethernet{idx}")
                                } else {
                                    dev_key.clone()
                                },
                                label: if dev_label.is_empty() {
                                    None
                                } else {
                                    Some(dev_label.clone())
                                },
                                adapter_type: Some(dev_xsi_type.clone()),
                                mac_address: if dev_mac.is_empty() {
                                    None
                                } else {
                                    Some(dev_mac.clone())
                                },
                                network_id: net_id,
                                network_name: net_name,
                                vlan_mode: VlanMode::Unknown,
                                vlan_id: None,
                                connected: dev_connected,
                                ip_addresses: Vec::new(),
                            });
                        } else if dev_xsi_type == "VirtualCdrom"
                            && dev_file_name.to_ascii_lowercase().ends_with(".iso")
                            && dev_connected == Some(true)
                        {
                            has_iso_attached = Some(true);
                        } else if dev_xsi_type == "VirtualTPM" {
                            tpm_present = Some(true);
                        } else if dev_xsi_type == "VirtualUSB" {
                            has_usb_passthrough = Some(true);
                        } else if dev_xsi_type == "VirtualPCIPassthrough" {
                            if dev_backing_xsi_type.contains("Vmiop") {
                                has_vgpu = Some(true);
                            } else {
                                has_pci_passthrough = Some(true);
                            }
                        }
                    }
                    prop_depth = prop_depth.saturating_sub(1);
                    if prop_depth == 0 {
                        prop_name.clear();
                    }
                }
                current_tag.clear();
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }

    vms
}

fn parse_power_state(val: &str) -> PowerState {
    match val {
        "poweredOn" => PowerState::PoweredOn,
        "poweredOff" => PowerState::PoweredOff,
        "suspended" => PowerState::Suspended,
        _ => PowerState::Unknown,
    }
}

fn infer_os_family(guest_full_name: Option<&str>, guest_id: Option<&str>) -> GuestOsFamily {
    let combined = format!(
        "{} {}",
        guest_full_name.unwrap_or_default(),
        guest_id.unwrap_or_default()
    )
    .to_ascii_lowercase();
    if combined.contains("windows") || combined.contains("win20") || combined.contains("win1") {
        GuestOsFamily::Windows
    } else if combined.contains("linux")
        || combined.contains("ubuntu")
        || combined.contains("debian")
        || combined.contains("centos")
        || combined.contains("rhel")
        || combined.contains("suse")
        || combined.contains("sles")
        || combined.contains("alpine")
        || combined.contains("fedora")
        || combined.contains("rocky")
        || combined.contains("alma")
        || combined.contains("oracle")
        || combined.contains("photon")
    {
        GuestOsFamily::Linux
    } else if combined.contains("bsd") {
        GuestOsFamily::Bsd
    } else {
        GuestOsFamily::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vsphere_version_parsing_works_for_6_to_9() {
        assert_eq!(
            VsphereVersion::parse("6.0.0"),
            Some(VsphereVersion { major: 6, minor: 0 })
        );
        assert!(!VsphereVersion::parse("6.0").unwrap().at_least(6, 5));
        assert!(VsphereVersion::parse("6.5.0").unwrap().at_least(6, 5));
        assert!(VsphereVersion::parse("6.7.3").unwrap().at_least(6, 5));
        assert!(VsphereVersion::parse("7.0.3.0").unwrap().at_least(7, 0));
        assert!(VsphereVersion::parse("8.0.3.0").unwrap().at_least(8, 0));
        assert!(VsphereVersion::parse("9.0.0.0").unwrap().at_least(9, 0));
    }

    #[test]
    fn infer_os_family_uses_guest_id_and_full_name() {
        assert_eq!(
            infer_os_family(None, Some("other5xLinux64Guest")),
            GuestOsFamily::Linux
        );
        assert_eq!(
            infer_os_family(None, Some("windows2019srvNext_64Guest")),
            GuestOsFamily::Windows
        );
        assert_eq!(
            infer_os_family(Some("FreeBSD 14"), None),
            GuestOsFamily::Bsd
        );
    }
}
