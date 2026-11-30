//! Duenner `wasm-bindgen`-Adapter fuer den ZeroLog Migrate Offline-Planer.
//! Alle Funktionen laufen vollstaendig lokal im Browser Web Worker ohne Netzwerkanfragen.

use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

use migrate_core::cluster::cutover::plan_cutover;
use migrate_core::cluster::ha::translate_ha;
use migrate_core::cluster::placement::{apply_placement, solve_placement};
use migrate_core::cluster::PlacementResult;
use migrate_core::generators::generate_configs;
use migrate_core::mapping::auto_map_plan;
use migrate_core::models::{Diagnostic, MigrationPlan};
use migrate_core::parsers::{
    export_inventory_csv as core_export_inventory_csv, parse_rvtools_csv_bundle,
    parse_rvtools_xlsx, parse_vmx, ParserLimits,
};
use migrate_core::plan::{
    compute_plan_digest, export_plan_json as core_export_plan_json, parse_plan_json,
    sample_cluster_plan, sample_inventory_plan,
};
use migrate_core::validator::validate_plan;
use migrate_core::CORE_VERSION;

#[derive(Debug, Deserialize)]
struct CsvBundleFileInput {
    name: String,
    #[serde(default)]
    bytes: Option<Vec<u8>>,
    #[serde(default)]
    content: Option<String>,
}

#[derive(Debug, Serialize)]
struct AutoMapResponse {
    plan: MigrationPlan,
    diagnostics: Vec<Diagnostic>,
}

#[derive(Debug, Serialize)]
struct ApplyPlacementResponse {
    plan: MigrationPlan,
    result: PlacementResult,
}

fn to_js_err(msg: String) -> JsValue {
    JsValue::from_str(&msg)
}

/// Pure-Rust Kernimplementierungen (auch direkt unter native `cargo test` testbar).
pub mod bridge {
    use super::*;

    pub fn parse_rvtools_xlsx_json_impl(bytes: &[u8]) -> Result<String, String> {
        let res = parse_rvtools_xlsx(bytes, &ParserLimits::default()).map_err(|e| e.to_string())?;
        serde_json::to_string(&res).map_err(|e| e.to_string())
    }

    pub fn parse_rvtools_csv_bundle_json_impl(bundle_json: &str) -> Result<String, String> {
        let files: Vec<CsvBundleFileInput> = serde_json::from_str(bundle_json)
            .map_err(|e| format!("Ungueltiges CSV-Bundle-JSON: {e}"))?;
        let owned: Vec<(String, Vec<u8>)> = files
            .into_iter()
            .map(|f| {
                let data = match (f.bytes, f.content) {
                    (Some(b), _) => b,
                    (None, Some(c)) => c.into_bytes(),
                    (None, None) => Vec::new(),
                };
                (f.name, data)
            })
            .collect();
        let refs: Vec<(&str, &[u8])> = owned
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        let res =
            parse_rvtools_csv_bundle(&refs, &ParserLimits::default()).map_err(|e| e.to_string())?;
        serde_json::to_string(&res).map_err(|e| e.to_string())
    }

    pub fn parse_vmx_json_impl(raw: &str) -> Result<String, String> {
        let res = parse_vmx(raw, &ParserLimits::default()).map_err(|e| e.to_string())?;
        serde_json::to_string(&res).map_err(|e| e.to_string())
    }

    pub fn validate_plan_json_impl(plan_json: &str) -> Result<String, String> {
        let plan = parse_plan_json(plan_json).map_err(|e| e.to_string())?;
        let result = validate_plan(&plan);
        serde_json::to_string(&result).map_err(|e| e.to_string())
    }

    pub fn auto_map_plan_json_impl(plan_json: &str) -> Result<String, String> {
        let mut plan = parse_plan_json(plan_json).map_err(|e| e.to_string())?;
        let diagnostics = auto_map_plan(&mut plan);
        let response = AutoMapResponse { plan, diagnostics };
        serde_json::to_string(&response).map_err(|e| e.to_string())
    }

    pub fn generate_configs_json_impl(
        plan_json: &str,
        current_interfaces: Option<&str>,
    ) -> Result<String, String> {
        let plan = parse_plan_json(plan_json).map_err(|e| e.to_string())?;
        let generated = generate_configs(&plan, current_interfaces).map_err(|e| e.to_string())?;
        serde_json::to_string(&generated).map_err(|e| e.to_string())
    }

    pub fn sample_plan_json_impl() -> String {
        let plan = sample_inventory_plan();
        serde_json::to_string_pretty(&plan).unwrap_or_else(|_| "{}".to_string())
    }

    pub fn sample_cluster_plan_json_impl() -> String {
        let plan = sample_cluster_plan();
        serde_json::to_string_pretty(&plan).unwrap_or_else(|_| "{}".to_string())
    }

    /// `PlacementResult` als JSON (Plan bleibt unveraendert).
    pub fn solve_placement_json_impl(plan_json: &str) -> Result<String, String> {
        let plan = parse_plan_json(plan_json).map_err(|e| e.to_string())?;
        serde_json::to_string(&solve_placement(&plan)).map_err(|e| e.to_string())
    }

    /// `{"plan": <Plan mit gesetzten target_node>, "result": <PlacementResult>}`.
    pub fn apply_placement_json_impl(plan_json: &str) -> Result<String, String> {
        let mut plan = parse_plan_json(plan_json).map_err(|e| e.to_string())?;
        let result = solve_placement(&plan);
        apply_placement(&mut plan, &result);
        serde_json::to_string(&ApplyPlacementResponse { plan, result }).map_err(|e| e.to_string())
    }

    /// `HaTranslation` als JSON fuer die angegebene PVE-Hauptversion (z. B. 8 oder 9).
    pub fn translate_ha_json_impl(plan_json: &str, pve_major: u32) -> Result<String, String> {
        let plan = parse_plan_json(plan_json).map_err(|e| e.to_string())?;
        serde_json::to_string(&translate_ha(&plan, pve_major)).map_err(|e| e.to_string())
    }

    /// `CutoverPlan` als JSON.
    pub fn plan_cutover_json_impl(plan_json: &str) -> Result<String, String> {
        let plan = parse_plan_json(plan_json).map_err(|e| e.to_string())?;
        serde_json::to_string(&plan_cutover(&plan)).map_err(|e| e.to_string())
    }

    pub fn import_plan_json_impl(raw: &str) -> Result<String, String> {
        let plan = parse_plan_json(raw).map_err(|e| e.to_string())?;
        serde_json::to_string(&plan).map_err(|e| e.to_string())
    }

    pub fn export_plan_json_impl(plan_json: &str) -> Result<String, String> {
        let plan = parse_plan_json(plan_json).map_err(|e| e.to_string())?;
        core_export_plan_json(&plan).map_err(|e| e.to_string())
    }

    pub fn export_inventory_csv_impl(plan_json: &str) -> Result<String, String> {
        let plan = parse_plan_json(plan_json).map_err(|e| e.to_string())?;
        Ok(core_export_inventory_csv(&plan))
    }

    pub fn compute_plan_digest_str_impl(plan_json: &str) -> Result<String, String> {
        let plan = parse_plan_json(plan_json).map_err(|e| e.to_string())?;
        Ok(compute_plan_digest(&plan))
    }
}

#[wasm_bindgen]
pub fn parse_rvtools_xlsx_json(bytes: &[u8]) -> Result<String, JsValue> {
    bridge::parse_rvtools_xlsx_json_impl(bytes).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn parse_rvtools_csv_bundle_json(bundle_json: &str) -> Result<String, JsValue> {
    bridge::parse_rvtools_csv_bundle_json_impl(bundle_json).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn parse_vmx_json(raw: &str) -> Result<String, JsValue> {
    bridge::parse_vmx_json_impl(raw).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn validate_plan_json(plan_json: &str) -> Result<String, JsValue> {
    bridge::validate_plan_json_impl(plan_json).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn auto_map_plan_json(plan_json: &str) -> Result<String, JsValue> {
    bridge::auto_map_plan_json_impl(plan_json).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn generate_configs_json(
    plan_json: &str,
    current_interfaces: Option<String>,
) -> Result<String, JsValue> {
    bridge::generate_configs_json_impl(plan_json, current_interfaces.as_deref()).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn sample_plan_json() -> String {
    bridge::sample_plan_json_impl()
}

#[wasm_bindgen]
pub fn sample_cluster_plan_json() -> String {
    bridge::sample_cluster_plan_json_impl()
}

#[wasm_bindgen]
pub fn solve_placement_json(plan_json: &str) -> Result<String, JsValue> {
    bridge::solve_placement_json_impl(plan_json).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn apply_placement_json(plan_json: &str) -> Result<String, JsValue> {
    bridge::apply_placement_json_impl(plan_json).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn translate_ha_json(plan_json: &str, pve_major: u32) -> Result<String, JsValue> {
    bridge::translate_ha_json_impl(plan_json, pve_major).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn plan_cutover_json(plan_json: &str) -> Result<String, JsValue> {
    bridge::plan_cutover_json_impl(plan_json).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn import_plan_json(raw: &str) -> Result<String, JsValue> {
    bridge::import_plan_json_impl(raw).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn export_plan_json(plan_json: &str) -> Result<String, JsValue> {
    bridge::export_plan_json_impl(plan_json).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn export_inventory_csv(plan_json: &str) -> Result<String, JsValue> {
    bridge::export_inventory_csv_impl(plan_json).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn compute_plan_digest_str(plan_json: &str) -> Result<String, JsValue> {
    bridge::compute_plan_digest_str_impl(plan_json).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn core_version() -> String {
    CORE_VERSION.to_string()
}

#[cfg(test)]
mod tests {
    use super::bridge::*;

    #[test]
    fn wasm_bridge_sample_validate_automap_export_roundtrip() {
        let sample = sample_plan_json_impl();
        let digest1 = compute_plan_digest_str_impl(&sample).expect("digest");
        assert!(digest1.starts_with("sha256:"));

        let validated = validate_plan_json_impl(&sample).expect("validate");
        assert!(validated.contains("\"plan_digest\""));

        let mapped = auto_map_plan_json_impl(&sample).expect("automap");
        assert!(mapped.contains("\"plan\""));

        let generated = generate_configs_json_impl(&sample, None).expect("generate");
        assert!(generated.contains("qm create"));

        let exported = export_plan_json_impl(&sample).expect("export");
        let reimported = import_plan_json_impl(&exported).expect("reimport");
        let digest2 = compute_plan_digest_str_impl(&reimported).expect("digest2");
        assert_eq!(digest1, digest2);

        let csv_out = export_inventory_csv_impl(&sample).expect("csv");
        assert!(csv_out.contains("app-web-01"));
    }

    #[test]
    fn wasm_bridge_parses_vmx_and_csv_bundle() {
        let vmx = r#"
displayName = "wasm-test-vm"
guestOS = "ubuntu-64"
memsize = "4096"
numvcpus = "2"
firmware = "efi"
scsi0.virtualDev = "pvscsi"
scsi0:0.present = "TRUE"
scsi0:0.fileName = "wasm-test-vm.vmdk"
ethernet0.present = "TRUE"
ethernet0.virtualDev = "vmxnet3"
ethernet0.networkName = "VLAN100"
"#;
        let vmx_json = parse_vmx_json_impl(vmx).expect("vmx parse");
        assert!(vmx_json.contains("wasm-test-vm"));

        let bundle = serde_json::json!([
            {
                "name": "vInfo.csv",
                "content": "VM,VM ID,VI SDK UUID,Powerstate,CPUs,Memory,Firmware\nweb-01,vm-1,vc-1,poweredOn,2,4096,efi\n"
            }
        ])
        .to_string();
        let csv_json = parse_rvtools_csv_bundle_json_impl(&bundle).expect("csv bundle parse");
        assert!(csv_json.contains("vc-1:vm-1"));
    }

    #[test]
    fn wasm_bridge_cluster_placement_ha_and_cutover() {
        let sample = sample_cluster_plan_json_impl();
        assert!(validate_plan_json_impl(&sample).is_ok());

        let placement: serde_json::Value =
            serde_json::from_str(&solve_placement_json_impl(&sample).expect("placement")).unwrap();
        assert_eq!(placement["assignments"].as_array().unwrap().len(), 8);
        assert!(placement["unplaced"].as_array().unwrap().is_empty());
        assert_eq!(placement["n_plus_one"]["satisfied"], true);

        let applied: serde_json::Value =
            serde_json::from_str(&apply_placement_json_impl(&sample).expect("apply")).unwrap();
        assert!(applied["plan"]["vms"]
            .as_array()
            .unwrap()
            .iter()
            .all(|v| v["target_config"]["target_node"].is_string()));
        assert_eq!(applied["result"]["assignments"], placement["assignments"]);
        // Das angewendete Plan-JSON ist wieder importierbar.
        import_plan_json_impl(&applied["plan"].to_string()).expect("reimport");

        let ha9: serde_json::Value =
            serde_json::from_str(&translate_ha_json_impl(&sample, 9).expect("ha9")).unwrap();
        assert_eq!(ha9["mode"], "native_rules");
        assert_eq!(ha9["rules"].as_array().unwrap().len(), 3);
        let ha8: serde_json::Value =
            serde_json::from_str(&translate_ha_json_impl(&sample, 8).expect("ha8")).unwrap();
        assert_eq!(ha8["mode"], "groups");
        assert!(ha8["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "MIG-HA-NEG-AFFINITY-DEGRADED"));

        let cutover: serde_json::Value =
            serde_json::from_str(&plan_cutover_json_impl(&sample).expect("cutover")).unwrap();
        assert_eq!(cutover["waves"].as_array().unwrap().len(), 2);
        assert!(cutover["total_schedule_seconds"].as_u64().unwrap() > 0);

        let generated = generate_configs_json_impl(&sample, None).expect("generate");
        assert!(generated.contains("ha_script"));
        assert!(solve_placement_json_impl("{kaputt").is_err());
    }
}
