//! Warm-Migration (M5) fuer VMware: CBT, Snapshots, `QueryChangedDiskAreas`, `ExportSnapshot`
//! und Datastore-Dateizugriff ueber `/folder` - ausschliesslich vSphere SOAP + HTTP, ohne VDDK.
//!
//! Kindmodul von `vmware`, damit Session-Cookie, SOAP-Helfer und SSRF-Pruefung des
//! bestehenden Clients ohne Sichtbarkeitsaenderungen mitgenutzt werden.
//!
//! Funktioniert gegen ESXi 6.5–8.0 direkt (dcPath `ha-datacenter`) und ueber vCenter
//! (dcPath aus der Inventar-Hierarchie der VM).

use std::time::Duration;

use async_trait::async_trait;
use axum::http::StatusCode;
use futures_util::TryStreamExt;
use quick_xml::events::Event;
use quick_xml::Reader;
use url::Url;

use super::{
    check_soap_fault, extract_lease_state, extract_xml_tag_text, extract_xsi_type, local_name,
    parse_nfc_device_urls, parse_power_state, xml_escape, VmwareClient,
};
use crate::error::{RunnerError, MIG_SEC_SSRF_BLOCKED, MIG_SRC_LEASE_EXPIRED};
use crate::providers::traits::{DiskByteStream, ExportLease};
use crate::providers::warm_traits::{
    ChangedArea, DiskChangeInfo, SnapshotRef, SourceWarm, WarmDiskInfo, WarmVmState,
};
use crate::security::{validate_outbound_url, validate_redirect_target};

/// Diagnosecode fuer nicht lesbare/gesperrte Datastore-Dateien (z.B. offene Delta-Disk).
pub const MIG_WARM_DATASTORE_FILE_UNAVAILABLE: &str = "MIG-WARM-DATASTORE-FILE-UNAVAILABLE";
/// Diagnosecode fuer fehlgeschlagene vSphere-Tasks im Warm-Pfad.
pub const MIG_WARM_TASK_FAILED: &str = "MIG-WARM-TASK-FAILED";

/// Obergrenze fuer das Warten auf vSphere-Tasks (Konsolidierung grosser Deltas dauert).
const TASK_MAX_WAIT: Duration = Duration::from_secs(6 * 3600);

impl VmwareClient {
    async fn warm_retrieve(
        &self,
        obj_type: &str,
        moref: &str,
        paths: &[&str],
    ) -> Result<String, RunnerError> {
        self.ensure_logged_in().await?;
        let pc = self
            .service_instance
            .read()
            .expect("service_instance lock")
            .property_collector
            .clone();
        let path_xml: String = paths
            .iter()
            .map(|p| format!("<pathSet>{}</pathSet>", xml_escape(p)))
            .collect();
        let body = format!(
            r#"<RetrievePropertiesEx xmlns="urn:vim25">
  <_this type="PropertyCollector">{}</_this>
  <specSet>
    <propSet><type>{}</type>{}</propSet>
    <objectSet><obj type="{}">{}</obj></objectSet>
  </specSet>
  <options/>
</RetrievePropertiesEx>"#,
            xml_escape(&pc),
            xml_escape(obj_type),
            path_xml,
            xml_escape(obj_type),
            xml_escape(moref)
        );
        self.soap_call(&body, false).await
    }

    /// Wartet auf einen vSphere-Task und liefert `info.result` (Text, z.B. Snapshot-MoRef).
    async fn warm_wait_task(&self, task_moref: &str, what: &str) -> Result<String, RunnerError> {
        let started = std::time::Instant::now();
        let mut delay = Duration::from_millis(100);
        loop {
            let xml = self
                .warm_retrieve(
                    "Task",
                    task_moref,
                    &["info.state", "info.result", "info.error"],
                )
                .await?;
            let props = parse_prop_texts(&xml);
            let state = props
                .iter()
                .find(|(n, _)| n == "info.state")
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            match state.as_str() {
                "success" => {
                    return Ok(props
                        .iter()
                        .find(|(n, _)| n == "info.result")
                        .map(|(_, v)| v.clone())
                        .unwrap_or_default());
                }
                "error" => {
                    let fault = extract_fault_type(&xml).unwrap_or_else(|| "Fault".to_string());
                    let msg = extract_xml_tag_text(&xml, "localizedMessage")
                        .unwrap_or_else(|| "ohne Meldung".to_string());
                    return Err(RunnerError::coded(
                        MIG_WARM_TASK_FAILED,
                        format!(
                            "vSphere-Task '{what}' ({task_moref}) fehlgeschlagen: {fault}: {msg}"
                        ),
                        Some("vSphere-Taskliste und Ereignisse der VM pruefen.".into()),
                        StatusCode::BAD_GATEWAY,
                    ));
                }
                _ => {}
            }
            if started.elapsed() > TASK_MAX_WAIT {
                return Err(RunnerError::AmbiguousState(format!(
                    "vSphere-Task '{what}' ({task_moref}) hat das Zeitlimit ueberschritten."
                )));
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(Duration::from_secs(2));
        }
    }

    async fn warm_start_task(&self, body: &str, what: &str) -> Result<String, RunnerError> {
        self.ensure_logged_in().await?;
        let xml = self.soap_call(body, false).await?;
        let task = extract_xml_tag_text(&xml, "returnval").ok_or_else(|| {
            RunnerError::Provider(format!("{what} lieferte keine Task-Referenz."))
        })?;
        self.warm_wait_task(&task, what).await
    }

    /// Pollt eine HttpNfcLease bis `ready` (gleiche Regeln wie der Cold-Export inkl. `*`-Host
    /// und strikter SSRF-Pruefung jeder Device-URL).
    async fn warm_lease_ready(
        &self,
        lease_id: String,
        vm_stable_id: &str,
    ) -> Result<ExportLease, RunnerError> {
        let is_vcenter = self
            .service_instance
            .read()
            .expect("service_instance lock")
            .is_vcenter();
        for _attempt in 0..120 {
            let poll_xml = self
                .warm_retrieve("HttpNfcLease", &lease_id, &["state", "info", "error"])
                .await?;
            let state = extract_lease_state(&poll_xml).unwrap_or_default();
            if state.eq_ignore_ascii_case("ready") {
                let mut disks = Vec::new();
                for mut d in parse_nfc_device_urls(&poll_xml) {
                    if d.url.contains("://*") {
                        if let Some(host) = self.sdk_url.host_str() {
                            d.url = match self.sdk_url.port() {
                                Some(port) if d.url.contains("://*/") => {
                                    d.url.replacen("://*/", &format!("://{host}:{port}/"), 1)
                                }
                                _ => d.url.replacen("://*", &format!("://{host}"), 1),
                            };
                        }
                    }
                    if let Err(err) = validate_outbound_url(
                        &d.url,
                        &self.config.allowed_hosts,
                        self.config.allow_local_http,
                    ) {
                        if is_vcenter {
                            return Err(RunnerError::coded(
                                MIG_SEC_SSRF_BLOCKED,
                                format!(
                                    "vCenter ExportSnapshot-Lease liefert ESXi-Daten-URL '{}', deren Host nicht freigegeben ist.",
                                    d.url
                                ),
                                Some("ESXi-Hosts in --source-allowed-hosts (und ggf. --source-tls-sha256) freigeben.".into()),
                                StatusCode::FORBIDDEN,
                            ));
                        }
                        return Err(err);
                    }
                    disks.push(d);
                }
                return Ok(ExportLease {
                    lease_id,
                    vm_stable_id: vm_stable_id.to_string(),
                    disks,
                    supports_resume: false,
                });
            } else if state.eq_ignore_ascii_case("error") {
                check_soap_fault(&poll_xml)?;
                return Err(RunnerError::Provider(format!(
                    "HttpNfcLease '{lease_id}' (ExportSnapshot) meldete Fehlerstatus."
                )));
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        Err(RunnerError::coded(
            MIG_SRC_LEASE_EXPIRED,
            format!("HttpNfcLease '{lease_id}' (ExportSnapshot) wurde nicht rechtzeitig 'ready'."),
            Some("vSphere-Tasks pruefen und Pre-Copy erneut anstossen.".into()),
            StatusCode::GATEWAY_TIMEOUT,
        ))
    }

    /// Datacenter-Inventarpfad fuer `/folder?dcPath=` (ESXi direkt: `ha-datacenter`).
    async fn warm_datacenter_path(&self, vm_moref: &str) -> Result<String, RunnerError> {
        Ok(self.warm_datacenter(vm_moref).await?.0)
    }

    /// (Inventarpfad fuer `dcPath`, Datacenter-MoRef fuer FileManager/VirtualDiskManager).
    async fn warm_datacenter(&self, vm_moref: &str) -> Result<(String, String), RunnerError> {
        let (is_vcenter, root) = {
            let sc = self.service_instance.read().expect("service_instance lock");
            (sc.is_vcenter(), sc.root_folder.clone())
        };
        if !is_vcenter {
            return Ok(("ha-datacenter".to_string(), "ha-datacenter".to_string()));
        }
        let mut obj = ("VirtualMachine".to_string(), vm_moref.to_string());
        let mut dc_name: Option<String> = None;
        let mut dc_moref = String::new();
        let mut folders: Vec<String> = Vec::new();
        for _ in 0..64 {
            let xml = self
                .warm_retrieve(&obj.0, &obj.1, &["name", "parent"])
                .await?;
            let (name, parent) = parse_name_parent(&xml);
            if obj.0 == "Datacenter" {
                dc_name = name;
                dc_moref = obj.1.clone();
            } else if dc_name.is_some() && obj.0 == "Folder" && obj.1 != root {
                if let Some(n) = name {
                    folders.push(n);
                }
            }
            match parent {
                Some(p) if p.1 != root => obj = p,
                _ => break,
            }
        }
        let dc = dc_name.ok_or_else(|| {
            RunnerError::Provider(format!(
                "Datacenter der VM '{vm_moref}' im vCenter-Inventar nicht gefunden."
            ))
        })?;
        folders.reverse();
        folders.push(dc);
        Ok((folders.join("/"), dc_moref))
    }

    /// MoRefs von VirtualDiskManager und FileManager aus dem ServiceContent.
    async fn warm_disk_managers(&self) -> Result<(String, String), RunnerError> {
        let xml = self
            .soap_call(
                r#"<RetrieveServiceContent xmlns="urn:vim25"><_this type="ServiceInstance">ServiceInstance</_this></RetrieveServiceContent>"#,
                false,
            )
            .await?;
        let vdm = extract_xml_tag_text(&xml, "virtualDiskManager").ok_or_else(|| {
            RunnerError::Provider("ServiceContent ohne virtualDiskManager.".to_string())
        })?;
        let fm = extract_xml_tag_text(&xml, "fileManager")
            .ok_or_else(|| RunnerError::Provider("ServiceContent ohne fileManager.".to_string()))?;
        Ok((vdm, fm))
    }

    fn warm_datastore_url(&self, datastore_path: &str, dc_path: &str) -> Result<Url, RunnerError> {
        let (ds, rel) = split_datastore_path(datastore_path).ok_or_else(|| {
            RunnerError::Provider(format!(
                "Ungueltiger Datastore-Pfad '{datastore_path}' (erwartet '[ds] ordner/datei')."
            ))
        })?;
        if rel.split('/').any(|seg| seg == ".." || seg.is_empty()) {
            return Err(RunnerError::coded(
                MIG_SEC_SSRF_BLOCKED,
                format!("Datastore-Pfad '{datastore_path}' enthaelt unzulaessige Segmente."),
                None,
                StatusCode::FORBIDDEN,
            ));
        }
        let mut url = self.sdk_url.clone();
        url.set_query(None);
        url.set_fragment(None);
        {
            let mut segs = url.path_segments_mut().map_err(|_| {
                RunnerError::Internal("SDK-URL ist keine hierarchische URL.".to_string())
            })?;
            segs.clear();
            segs.push("folder");
            for seg in rel.split('/') {
                segs.push(seg);
            }
        }
        url.query_pairs_mut()
            .append_pair("dcPath", dc_path)
            .append_pair("dsName", &ds);
        validate_outbound_url(
            url.as_str(),
            &self.config.allowed_hosts,
            self.config.allow_local_http,
        )
    }
}

#[async_trait]
impl SourceWarm for VmwareClient {
    async fn warm_vm_state(&self, vm_stable_id: &str) -> Result<WarmVmState, RunnerError> {
        let moref = self.resolve_moref(vm_stable_id).to_string();
        let xml = self
            .warm_retrieve(
                "VirtualMachine",
                &moref,
                &[
                    "runtime.powerState",
                    "config.changeTrackingEnabled",
                    "snapshot",
                    "config.hardware.device",
                ],
            )
            .await?;
        let props = parse_prop_texts(&xml);
        let get = |n: &str| {
            props
                .iter()
                .find(|(k, _)| k == n)
                .map(|(_, v)| v.trim().to_string())
        };
        let sc = self
            .service_instance
            .read()
            .expect("service_instance lock")
            .clone();
        Ok(WarmVmState {
            api_version: sc.api_version.clone().or(sc.about_version.clone()),
            is_vcenter: sc.is_vcenter(),
            change_tracking_enabled: get("config.changeTrackingEnabled")
                .map(|v| v.eq_ignore_ascii_case("true")),
            power_state: parse_power_state(&get("runtime.powerState").unwrap_or_default()),
            snapshots: parse_snapshot_tree(&xml),
            disks: parse_virtual_disks(&xml),
        })
    }

    async fn set_change_tracking(
        &self,
        vm_stable_id: &str,
        enabled: bool,
    ) -> Result<(), RunnerError> {
        let moref = self.resolve_moref(vm_stable_id);
        let body = format!(
            r#"<ReconfigVM_Task xmlns="urn:vim25"><_this type="VirtualMachine">{}</_this><spec><changeTrackingEnabled>{enabled}</changeTrackingEnabled></spec></ReconfigVM_Task>"#,
            xml_escape(moref)
        );
        self.warm_start_task(&body, "ReconfigVM_Task(changeTrackingEnabled)")
            .await?;
        Ok(())
    }

    async fn create_snapshot(
        &self,
        vm_stable_id: &str,
        name: &str,
        description: &str,
    ) -> Result<String, RunnerError> {
        let moref = self.resolve_moref(vm_stable_id);
        let body = format!(
            r#"<CreateSnapshot_Task xmlns="urn:vim25"><_this type="VirtualMachine">{}</_this><name>{}</name><description>{}</description><memory>false</memory><quiesce>false</quiesce></CreateSnapshot_Task>"#,
            xml_escape(moref),
            xml_escape(name),
            xml_escape(description)
        );
        let result = self.warm_start_task(&body, "CreateSnapshot_Task").await?;
        let snap = result.trim().to_string();
        if snap.is_empty() {
            return Err(RunnerError::Provider(
                "CreateSnapshot_Task lieferte keinen Snapshot-MoRef.".to_string(),
            ));
        }
        Ok(snap)
    }

    async fn snapshot_disks(&self, snapshot_moref: &str) -> Result<Vec<WarmDiskInfo>, RunnerError> {
        let xml = self
            .warm_retrieve(
                "VirtualMachineSnapshot",
                snapshot_moref,
                &["config.hardware.device"],
            )
            .await?;
        Ok(parse_virtual_disks(&xml))
    }

    async fn query_changed_disk_areas(
        &self,
        vm_stable_id: &str,
        snapshot_moref: &str,
        device_key: &str,
        start_offset: u64,
        change_id: &str,
    ) -> Result<DiskChangeInfo, RunnerError> {
        self.ensure_logged_in().await?;
        let key: i64 = device_key.trim().parse().map_err(|_| {
            RunnerError::Provider(format!(
                "Device-Key '{device_key}' ist nicht numerisch (QueryChangedDiskAreas)."
            ))
        })?;
        let moref = self.resolve_moref(vm_stable_id);
        let body = format!(
            r#"<QueryChangedDiskAreas xmlns="urn:vim25"><_this type="VirtualMachine">{}</_this><snapshot type="VirtualMachineSnapshot">{}</snapshot><deviceKey>{key}</deviceKey><startOffset>{start_offset}</startOffset><changeId>{}</changeId></QueryChangedDiskAreas>"#,
            xml_escape(moref),
            xml_escape(snapshot_moref),
            xml_escape(change_id)
        );
        let xml = self.soap_call(&body, false).await?;
        parse_disk_change_info(&xml).ok_or_else(|| {
            RunnerError::Provider("QueryChangedDiskAreas lieferte kein DiskChangeInfo.".to_string())
        })
    }

    async fn export_snapshot(
        &self,
        vm_stable_id: &str,
        snapshot_moref: &str,
    ) -> Result<ExportLease, RunnerError> {
        self.ensure_logged_in().await?;
        let body = format!(
            r#"<ExportSnapshot xmlns="urn:vim25"><_this type="VirtualMachineSnapshot">{}</_this></ExportSnapshot>"#,
            xml_escape(snapshot_moref)
        );
        let xml = self.soap_call(&body, false).await?;
        let lease_id = extract_xml_tag_text(&xml, "returnval").ok_or_else(|| {
            RunnerError::Provider("ExportSnapshot lieferte keine HttpNfcLease-Referenz.".into())
        })?;
        self.warm_lease_ready(lease_id, vm_stable_id).await
    }

    async fn open_datastore_file(
        &self,
        vm_stable_id: &str,
        datastore_path: &str,
        range: Option<(u64, u64)>,
    ) -> Result<DiskByteStream, RunnerError> {
        self.ensure_logged_in().await?;
        let moref = self.resolve_moref(vm_stable_id).to_string();
        let dc_path = self.warm_datacenter_path(&moref).await?;
        let url = self.warm_datastore_url(datastore_path, &dc_path)?;

        let mut req = self.http.get(url.clone());
        if let Some(cookie) = self.session_cookie.read().expect("cookie lock").clone() {
            req = req.header("Cookie", cookie);
        }
        if let Some((start, end)) = range {
            req = req.header("Range", format!("bytes={start}-{end}"));
        }
        let resp = req.send().await.map_err(|e| {
            RunnerError::coded(
                MIG_WARM_DATASTORE_FILE_UNAVAILABLE,
                format!("Datastore-Download '{datastore_path}' fehlgeschlagen: {e}"),
                None,
                StatusCode::BAD_GATEWAY,
            )
        })?;
        if resp.status().is_redirection() {
            let loc = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            validate_redirect_target(
                &url,
                loc,
                &self.config.allowed_hosts,
                self.config.allow_local_http,
            )?;
            return Err(RunnerError::coded(
                MIG_SEC_SSRF_BLOCKED,
                "Redirect waehrend Datastore-Download blockiert.",
                None,
                StatusCode::FORBIDDEN,
            ));
        }
        let status = resp.status();
        let ok = if range.is_some() {
            status == StatusCode::PARTIAL_CONTENT
        } else {
            status.is_success()
        };
        if !ok {
            return Err(RunnerError::coded(
                MIG_WARM_DATASTORE_FILE_UNAVAILABLE,
                format!(
                    "Datastore-Datei '{datastore_path}' nicht lesbar (HTTP {}{}).",
                    status.as_u16(),
                    if range.is_some() && status.is_success() {
                        ", Range wurde ignoriert"
                    } else {
                        ""
                    }
                ),
                Some(
                    "Datei ist ggf. durch die laufende VM gesperrt; Fallback auf ExportSnapshot."
                        .into(),
                ),
                StatusCode::BAD_GATEWAY,
            ));
        }
        let stream = resp.bytes_stream().map_err(|e| {
            RunnerError::coded(
                MIG_WARM_DATASTORE_FILE_UNAVAILABLE,
                format!("Fehler im Datastore-Datenstrom: {e}"),
                None,
                StatusCode::BAD_GATEWAY,
            )
        });
        Ok(Box::pin(stream))
    }

    async fn remove_snapshot(
        &self,
        snapshot_moref: &str,
        consolidate: bool,
    ) -> Result<(), RunnerError> {
        let body = format!(
            r#"<RemoveSnapshot_Task xmlns="urn:vim25"><_this type="VirtualMachineSnapshot">{}</_this><removeChildren>false</removeChildren><consolidate>{consolidate}</consolidate></RemoveSnapshot_Task>"#,
            xml_escape(snapshot_moref)
        );
        self.warm_start_task(&body, "RemoveSnapshot_Task").await?;
        Ok(())
    }

    async fn remove_all_snapshots(&self, vm_stable_id: &str) -> Result<(), RunnerError> {
        let moref = self.resolve_moref(vm_stable_id);
        // `consolidate` bewusst weggelassen: Default ist true, und das Element fehlt in alten APIs.
        let body = format!(
            r#"<RemoveAllSnapshots_Task xmlns="urn:vim25"><_this type="VirtualMachine">{}</_this></RemoveAllSnapshots_Task>"#,
            xml_escape(moref)
        );
        self.warm_start_task(&body, "RemoveAllSnapshots_Task")
            .await?;
        Ok(())
    }

    async fn make_datastore_directory(
        &self,
        vm_stable_id: &str,
        datastore_path: &str,
    ) -> Result<(), RunnerError> {
        self.ensure_logged_in().await?;
        let moref = self.resolve_moref(vm_stable_id).to_string();
        let (_, dc) = self.warm_datacenter(&moref).await?;
        let (_, fm) = self.warm_disk_managers().await?;
        let body = format!(
            r#"<MakeDirectory xmlns="urn:vim25"><_this type="FileManager">{}</_this><name>{}</name><datacenter type="Datacenter">{}</datacenter><createParentDirectories>true</createParentDirectories></MakeDirectory>"#,
            xml_escape(&fm),
            xml_escape(datastore_path),
            xml_escape(&dc)
        );
        match self.soap_call(&body, false).await {
            Ok(_) => Ok(()),
            // FileAlreadyExists: Ordner aus vorheriger Runde ist in Ordnung.
            Err(e) if e.to_string().to_ascii_lowercase().contains("exist") => Ok(()),
            Err(e) => Err(e),
        }
    }

    async fn copy_virtual_disk_thin(
        &self,
        vm_stable_id: &str,
        source_path: &str,
        dest_path: &str,
        capacity_kb: u64,
    ) -> Result<(), RunnerError> {
        self.ensure_logged_in().await?;
        let moref = self.resolve_moref(vm_stable_id).to_string();
        let (_, dc) = self.warm_datacenter(&moref).await?;
        let (vdm, _) = self.warm_disk_managers().await?;
        // destSpec ist auf ESXi Pflicht; Thin haelt den Platzbedarf bei der belegten Groesse.
        let body = format!(
            r#"<CopyVirtualDisk_Task xmlns="urn:vim25"><_this type="VirtualDiskManager">{vdm}</_this><sourceName>{src}</sourceName><sourceDatacenter type="Datacenter">{dc}</sourceDatacenter><destName>{dst}</destName><destDatacenter type="Datacenter">{dc}</destDatacenter><destSpec xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="FileBackedVirtualDiskSpec"><diskType>thin</diskType><adapterType>lsiLogic</adapterType><capacityKb>{capacity_kb}</capacityKb></destSpec><force>false</force></CopyVirtualDisk_Task>"#,
            vdm = xml_escape(&vdm),
            src = xml_escape(source_path),
            dst = xml_escape(dest_path),
            dc = xml_escape(&dc),
        );
        self.warm_start_task(&body, "CopyVirtualDisk_Task").await?;
        Ok(())
    }

    async fn delete_virtual_disk(
        &self,
        vm_stable_id: &str,
        disk_path: &str,
    ) -> Result<(), RunnerError> {
        self.ensure_logged_in().await?;
        let moref = self.resolve_moref(vm_stable_id).to_string();
        let (_, dc) = self.warm_datacenter(&moref).await?;
        let (vdm, _) = self.warm_disk_managers().await?;
        let body = format!(
            r#"<DeleteVirtualDisk_Task xmlns="urn:vim25"><_this type="VirtualDiskManager">{}</_this><name>{}</name><datacenter type="Datacenter">{}</datacenter></DeleteVirtualDisk_Task>"#,
            xml_escape(&vdm),
            xml_escape(disk_path),
            xml_escape(&dc)
        );
        self.warm_start_task(&body, "DeleteVirtualDisk_Task")
            .await?;
        Ok(())
    }

    async fn delete_datastore_file(
        &self,
        vm_stable_id: &str,
        datastore_path: &str,
    ) -> Result<(), RunnerError> {
        self.ensure_logged_in().await?;
        let moref = self.resolve_moref(vm_stable_id).to_string();
        let (_, dc) = self.warm_datacenter(&moref).await?;
        let (_, fm) = self.warm_disk_managers().await?;
        let body = format!(
            r#"<DeleteDatastoreFile_Task xmlns="urn:vim25"><_this type="FileManager">{}</_this><name>{}</name><datacenter type="Datacenter">{}</datacenter></DeleteDatastoreFile_Task>"#,
            xml_escape(&fm),
            xml_escape(datastore_path),
            xml_escape(&dc)
        );
        self.warm_start_task(&body, "DeleteDatastoreFile_Task")
            .await?;
        Ok(())
    }

    async fn datastore_free_space(
        &self,
        vm_stable_id: &str,
        datastore_name: &str,
    ) -> Result<Option<u64>, RunnerError> {
        let moref = self.resolve_moref(vm_stable_id).to_string();
        let xml = self
            .warm_retrieve("VirtualMachine", &moref, &["datastore"])
            .await?;
        for ds in parse_moref_list(&xml, "Datastore") {
            let dxml = self
                .warm_retrieve("Datastore", &ds, &["summary.name", "summary.freeSpace"])
                .await?;
            let props = parse_prop_texts(&dxml);
            let get = |n: &str| props.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone());
            if get("summary.name").as_deref() == Some(datastore_name) {
                return Ok(get("summary.freeSpace").and_then(|v| v.trim().parse().ok()));
            }
        }
        Ok(None)
    }
}

// ============================================================================
// Parser (quick-xml, pfadbasiert, damit verschachtelte `parent`-Backings nicht stoeren)
// ============================================================================

/// Zerlegt `[datastore1] ordner/datei.vmdk` in (`datastore1`, `ordner/datei.vmdk`).
pub fn split_datastore_path(path: &str) -> Option<(String, String)> {
    let rest = path.trim().strip_prefix('[')?;
    let end = rest.find(']')?;
    let ds = rest[..end].trim();
    let rel = rest[end + 1..].trim().trim_start_matches('/');
    if ds.is_empty() || rel.is_empty() {
        return None;
    }
    Some((ds.to_string(), rel.to_string()))
}

/// `propSet`-Name -> verketteter Text des `val` (fuer skalare Properties).
fn parse_prop_texts(xml: &str) -> Vec<(String, String)> {
    let mut reader = Reader::from_str(xml);
    let mut buf = Vec::new();
    let mut out: Vec<(String, String)> = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut name = String::new();
    let mut val = String::new();
    let mut in_prop = false;
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let n = local_name(e.name().as_ref());
                if n == "propSet" {
                    in_prop = true;
                    name.clear();
                    val.clear();
                }
                stack.push(n);
            }
            Ok(Event::Text(t)) if in_prop => {
                if let Ok(txt) = t.unescape() {
                    let txt = txt.trim();
                    if txt.is_empty() {
                    } else if stack.last().map(|s| s == "name").unwrap_or(false)
                        && stack.len() >= 2
                        && stack[stack.len() - 2] == "propSet"
                    {
                        name = txt.to_string();
                    } else if stack.iter().any(|s| s == "val") {
                        if !val.is_empty() {
                            val.push(' ');
                        }
                        val.push_str(txt);
                    }
                }
            }
            Ok(Event::End(_)) => {
                if let Some(n) = stack.pop() {
                    if n == "propSet" && in_prop {
                        in_prop = false;
                        out.push((name.clone(), val.clone()));
                    }
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    out
}

fn extract_fault_type(xml: &str) -> Option<String> {
    let mut reader = Reader::from_str(xml);
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                if local_name(e.name().as_ref()) == "fault" {
                    return extract_xsi_type(&e);
                }
            }
            Ok(Event::Eof) | Err(_) => return None,
            _ => {}
        }
        buf.clear();
    }
}

/// Liest `name` und `parent` (Typ + MoRef) aus einer RetrievePropertiesEx-Antwort.
fn parse_name_parent(xml: &str) -> (Option<String>, Option<(String, String)>) {
    let mut reader = Reader::from_str(xml);
    let mut buf = Vec::new();
    let mut prop = String::new();
    let mut current = String::new();
    let mut parent_type = String::new();
    let mut name = None;
    let mut parent = None;
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                current = local_name(e.name().as_ref());
                if current == "val" && prop == "parent" {
                    parent_type = e
                        .attributes()
                        .flatten()
                        .find(|a| a.key.as_ref() == b"type")
                        .and_then(|a| a.unescape_value().ok().map(|v| v.to_string()))
                        .unwrap_or_default();
                }
            }
            Ok(Event::Text(t)) => {
                if let Ok(txt) = t.unescape() {
                    let txt = txt.trim().to_string();
                    if txt.is_empty() {
                    } else if current == "name" {
                        prop = txt;
                    } else if current == "val" && prop == "name" {
                        name = Some(txt);
                    } else if current == "val" && prop == "parent" {
                        parent = Some((parent_type.clone(), txt));
                    }
                }
            }
            Ok(Event::End(_)) => current.clear(),
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    (name, parent)
}

/// Alle MoRef-Texte von Elementen mit `type="<obj_type>"` (z.B. `ArrayOfManagedObjectReference`).
pub fn parse_moref_list(xml: &str, obj_type: &str) -> Vec<String> {
    let mut reader = Reader::from_str(xml);
    let mut buf = Vec::new();
    let mut capture = false;
    let mut out = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                capture = local_name(e.name().as_ref()) != "obj"
                    && e.attributes().flatten().any(|a| {
                        a.key.as_ref() == b"type" && a.value.as_ref() == obj_type.as_bytes()
                    });
            }
            Ok(Event::Text(t)) if capture => {
                if let Ok(txt) = t.unescape() {
                    let txt = txt.trim();
                    if !txt.is_empty() && !out.iter().any(|o| o == txt) {
                        out.push(txt.to_string());
                    }
                }
            }
            Ok(Event::End(_)) => capture = false,
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    out
}

/// Snapshot-Baum (`rootSnapshotList`/`childSnapshotList`) flach als (MoRef, Name).
pub fn parse_snapshot_tree(xml: &str) -> Vec<SnapshotRef> {
    let mut reader = Reader::from_str(xml);
    let mut buf = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    // Je offenem Baumknoten (Tiefe) der Index des erzeugten Eintrags.
    let mut node_entry: Vec<(usize, usize)> = Vec::new();
    let mut out: Vec<SnapshotRef> = Vec::new();
    let is_tree = |s: &str| s == "rootSnapshotList" || s == "childSnapshotList";
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => stack.push(local_name(e.name().as_ref())),
            Ok(Event::Text(t)) => {
                let Ok(txt) = t.unescape() else { continue };
                let txt = txt.trim();
                if txt.is_empty() || stack.len() < 2 {
                    buf.clear();
                    continue;
                }
                let cur = stack[stack.len() - 1].as_str();
                let parent = stack[stack.len() - 2].as_str();
                if !is_tree(parent) {
                    buf.clear();
                    continue;
                }
                let depth = stack.len() - 1;
                if cur == "snapshot" {
                    out.push(SnapshotRef {
                        moref: txt.to_string(),
                        name: String::new(),
                    });
                    node_entry.retain(|(d, _)| *d < depth);
                    node_entry.push((depth, out.len() - 1));
                } else if cur == "name" {
                    if let Some((_, idx)) = node_entry.iter().rev().find(|(d, _)| *d == depth) {
                        out[*idx].name = txt.to_string();
                    }
                }
            }
            Ok(Event::End(_)) => {
                stack.pop();
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    out
}

/// `VirtualDisk`-Geraete aus `config.hardware.device` (VM oder Snapshot).
/// Nur das oberste Backing zaehlt; verschachtelte `parent`-Backings werden ignoriert.
pub fn parse_virtual_disks(xml: &str) -> Vec<WarmDiskInfo> {
    let mut reader = Reader::from_str(xml);
    let mut buf = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut disk_depth: Option<usize> = None;
    let mut cur = WarmDiskInfo::default();
    let mut cap_kb: Option<u64> = None;
    let mut cap_bytes: Option<u64> = None;
    let mut out = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let name = local_name(e.name().as_ref());
                stack.push(name.clone());
                match disk_depth {
                    None => {
                        if (name == "VirtualDevice" || name == "device")
                            && extract_xsi_type(&e).as_deref() == Some("VirtualDisk")
                        {
                            disk_depth = Some(stack.len());
                            cur = WarmDiskInfo::default();
                            cap_kb = None;
                            cap_bytes = None;
                        }
                    }
                    Some(d) => {
                        if stack.len() == d + 1 && name == "backing" {
                            cur.backing_type = extract_xsi_type(&e).unwrap_or_default();
                            cur.is_rdm = cur.backing_type.contains("RawDiskMapping");
                        }
                    }
                }
            }
            Ok(Event::Text(t)) => {
                if let (Some(d), Ok(txt)) = (disk_depth, t.unescape()) {
                    let txt = txt.trim().to_string();
                    let rel: Vec<&str> = stack[d..].iter().map(String::as_str).collect();
                    match rel.as_slice() {
                        ["key"] => cur.device_key = txt,
                        ["capacityInKB"] => cap_kb = txt.parse().ok(),
                        ["capacityInBytes"] => cap_bytes = txt.parse().ok(),
                        ["backing", "fileName"] => cur.file_name = txt,
                        ["backing", "changeId"] if !txt.is_empty() => cur.change_id = Some(txt),
                        ["backing", "diskMode"] => cur.disk_mode = Some(txt),
                        ["backing", "compatibilityMode"] => cur.is_rdm = true,
                        _ => {}
                    }
                }
            }
            Ok(Event::End(_)) => {
                if disk_depth == Some(stack.len()) {
                    cur.capacity_bytes = cap_bytes
                        .filter(|b| *b > 0)
                        .or(cap_kb.map(|k| k.saturating_mul(1024)))
                        .unwrap_or(0);
                    out.push(std::mem::take(&mut cur));
                    disk_depth = None;
                }
                stack.pop();
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    out
}

/// `DiskChangeInfo` aus der `QueryChangedDiskAreasResponse`.
pub fn parse_disk_change_info(xml: &str) -> Option<DiskChangeInfo> {
    let mut reader = Reader::from_str(xml);
    let mut buf = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut info = DiskChangeInfo::default();
    let mut seen = false;
    let mut area_start: Option<u64> = None;
    let mut area_len: Option<u64> = None;
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let n = local_name(e.name().as_ref());
                if n == "changedArea" {
                    area_start = None;
                    area_len = None;
                }
                stack.push(n);
            }
            Ok(Event::Text(t)) => {
                if let Ok(txt) = t.unescape() {
                    let v: Option<u64> = txt.trim().parse().ok();
                    let n = stack.len();
                    if n >= 2 && stack[n - 2] == "returnval" {
                        match stack[n - 1].as_str() {
                            "startOffset" => {
                                info.start_offset = v.unwrap_or(0);
                                seen = true;
                            }
                            "length" => {
                                info.length = v.unwrap_or(0);
                                seen = true;
                            }
                            _ => {}
                        }
                    } else if n >= 2 && stack[n - 2] == "changedArea" {
                        match stack[n - 1].as_str() {
                            "start" => area_start = v,
                            "length" => area_len = v,
                            _ => {}
                        }
                    }
                }
            }
            Ok(Event::End(_)) => {
                if let Some(n) = stack.pop() {
                    if n == "changedArea" {
                        if let (Some(start), Some(length)) = (area_start, area_len) {
                            if length > 0 {
                                info.changed_areas.push(ChangedArea { start, length });
                            }
                        }
                    }
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    seen.then_some(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moref_list_ignores_obj_element() {
        let xml = r#"<o><obj type="Datastore">datastore-1</obj><propSet><name>datastore</name><val><ManagedObjectReference type="Datastore">datastore-11</ManagedObjectReference><ManagedObjectReference type="Datastore">datastore-12</ManagedObjectReference></val></propSet></o>"#;
        assert_eq!(
            parse_moref_list(xml, "Datastore"),
            vec!["datastore-11".to_string(), "datastore-12".to_string()]
        );
    }

    #[test]
    fn datastore_path_split() {
        assert_eq!(
            split_datastore_path("[datastore1] vm/vm-000001.vmdk"),
            Some(("datastore1".into(), "vm/vm-000001.vmdk".into()))
        );
        assert_eq!(split_datastore_path("vm.vmdk"), None);
        assert_eq!(split_datastore_path("[ds] "), None);
    }

    #[test]
    fn disks_ignore_nested_parent_backing() {
        let xml = r#"<x><propSet><name>config.hardware.device</name><val>
<VirtualDevice xsi:type="VirtualLsiLogicController"><key>1000</key></VirtualDevice>
<VirtualDevice xsi:type="VirtualDisk"><key>2000</key>
 <backing xsi:type="VirtualDiskSeSparseBackingInfo"><fileName>[ds] vm/vm-000002.vmdk</fileName><diskMode>persistent</diskMode>
  <parent xsi:type="VirtualDiskFlatVer2BackingInfo"><fileName>[ds] vm/vm.vmdk</fileName><changeId>OLD/1</changeId></parent>
  <changeId>52 aa bb/7</changeId></backing>
 <capacityInKB>1024</capacityInKB><capacityInBytes>1048576</capacityInBytes></VirtualDevice>
<VirtualDevice xsi:type="VirtualDisk"><key>2001</key>
 <backing xsi:type="VirtualDiskRawDiskMappingVer1BackingInfo"><fileName>[ds] vm/rdm.vmdk</fileName><compatibilityMode>physicalMode</compatibilityMode><diskMode>independent_persistent</diskMode></backing>
 <capacityInKB>2048</capacityInKB></VirtualDevice>
</val></propSet></x>"#;
        let disks = parse_virtual_disks(xml);
        assert_eq!(disks.len(), 2);
        assert_eq!(disks[0].device_key, "2000");
        assert_eq!(disks[0].file_name, "[ds] vm/vm-000002.vmdk");
        assert_eq!(disks[0].change_id.as_deref(), Some("52 aa bb/7"));
        assert_eq!(disks[0].capacity_bytes, 1_048_576);
        assert!(!disks[0].is_rdm && !disks[0].is_independent());
        assert!(disks[1].is_rdm && disks[1].is_independent());
        assert_eq!(disks[1].capacity_bytes, 2048 * 1024);
    }

    #[test]
    fn snapshot_tree_flattened_with_names() {
        let xml = r#"<x><propSet><name>snapshot</name><val><currentSnapshot type="VirtualMachineSnapshot">snapshot-3</currentSnapshot>
<rootSnapshotList><snapshot type="VirtualMachineSnapshot">snapshot-1</snapshot><vm type="VirtualMachine">vm-1</vm><name>nightly</name>
 <childSnapshotList><snapshot type="VirtualMachineSnapshot">snapshot-3</snapshot><name>zlm-warm-base-job1</name></childSnapshotList>
</rootSnapshotList></val></propSet></x>"#;
        let snaps = parse_snapshot_tree(xml);
        assert_eq!(snaps.len(), 2);
        assert_eq!(snaps[0].moref, "snapshot-1");
        assert_eq!(snaps[0].name, "nightly");
        assert_eq!(snaps[1].moref, "snapshot-3");
        assert_eq!(snaps[1].name, "zlm-warm-base-job1");
    }

    #[test]
    fn change_info_parsed() {
        let xml = r#"<QueryChangedDiskAreasResponse><returnval><startOffset>0</startOffset><length>1048576</length>
<changedArea><start>65536</start><length>4096</length></changedArea><changedArea><start>131072</start><length>0</length></changedArea></returnval></QueryChangedDiskAreasResponse>"#;
        let info = parse_disk_change_info(xml).unwrap();
        assert_eq!(info.length, 1_048_576);
        assert_eq!(
            info.changed_areas,
            vec![ChangedArea {
                start: 65536,
                length: 4096
            }]
        );
        assert!(parse_disk_change_info("<x/>").is_none());
    }

    #[test]
    fn task_props_and_fault_type() {
        let xml = r#"<r><objects><propSet><name>info.state</name><val xsi:type="TaskInfoState">error</val></propSet>
<propSet><name>info.error</name><val xsi:type="LocalizedMethodFault"><fault xsi:type="FileFault"><file>x</file></fault><localizedMessage>locked</localizedMessage></val></propSet></objects></r>"#;
        let props = parse_prop_texts(xml);
        assert_eq!(props[0], ("info.state".into(), "error".into()));
        assert_eq!(extract_fault_type(xml).as_deref(), Some("FileFault"));
    }
}
