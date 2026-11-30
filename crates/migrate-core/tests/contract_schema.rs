use std::collections::HashSet;
use std::path::PathBuf;

use migrate_core::cluster::placement::{apply_placement, solve_placement};
use migrate_core::plan::{
    export_plan_json, parse_plan_json, sample_cluster_plan, sample_inventory_plan,
};
use migrate_core::validator::validate_plan;
use serde_json::Value;

fn schema_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../schemas/migration-plan.v1.schema.json")
}

/// Kontrakttest: prueft, dass serialisierte Rust-Modelle (`sample_inventory_plan`,
/// `export_plan_json`, `validate_plan`) exakt alle Pflichtfelder, erlaubten Eigenschaften
/// und Enum-Werte aus `schemas/migration-plan.v1.schema.json` einhalten (kein Schema-Drift).
#[test]
fn serialized_plan_matches_json_schema_v1_contract() {
    let schema_raw = std::fs::read_to_string(schema_path()).expect("read schema");
    let schema: Value = serde_json::from_str(&schema_raw).expect("parse schema");

    let mut plan = sample_inventory_plan();
    let validation = validate_plan(&plan);
    plan.diagnostics = validation.diagnostics;

    let exported = export_plan_json(&plan).expect("export sample plan");
    let reimported = parse_plan_json(&exported).expect("reimport exported plan");
    let plan_val: Value = serde_json::to_value(&reimported).expect("to_value");

    // 1. Top-level required & additionalProperties=false check
    check_object_against_schema(&plan_val, &schema, &schema, "$");

    // 2. Check all sub-objects against $defs
    let defs = schema.get("$defs").and_then(Value::as_object).unwrap();
    check_object_against_schema(
        plan_val.get("source").unwrap(),
        schema.get("properties").unwrap().get("source").unwrap(),
        &schema,
        "$.source",
    );
    check_object_against_schema(
        plan_val.get("target").unwrap(),
        schema.get("properties").unwrap().get("target").unwrap(),
        &schema,
        "$.target",
    );
    check_object_against_schema(
        plan_val.get("backup_policy").unwrap(),
        schema
            .get("properties")
            .unwrap()
            .get("backup_policy")
            .unwrap(),
        &schema,
        "$.backup_policy",
    );
    check_object_against_schema(
        plan_val.get("execution_settings").unwrap(),
        schema
            .get("properties")
            .unwrap()
            .get("execution_settings")
            .unwrap(),
        &schema,
        "$.execution_settings",
    );

    for (i, n) in plan_val["target"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        check_object_against_schema(
            n,
            &defs["TargetNode"],
            &schema,
            &format!("$.target.nodes[{i}]"),
        );
    }
    for (i, s) in plan_val["target"]["storages"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        check_object_against_schema(
            s,
            &defs["TargetStorage"],
            &schema,
            &format!("$.target.storages[{i}]"),
        );
    }
    for (i, n) in plan_val["target"]["networks"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        check_object_against_schema(
            n,
            &defs["TargetNetwork"],
            &schema,
            &format!("$.target.networks[{i}]"),
        );
    }
    for (i, m) in plan_val["network_mappings"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        check_object_against_schema(
            m,
            &defs["NetworkMapping"],
            &schema,
            &format!("$.network_mappings[{i}]"),
        );
    }
    for (i, m) in plan_val["storage_mappings"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        check_object_against_schema(
            m,
            &defs["StorageMapping"],
            &schema,
            &format!("$.storage_mappings[{i}]"),
        );
    }
    for (i, g) in plan_val["migration_groups"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        check_object_against_schema(
            g,
            &defs["MigrationGroup"],
            &schema,
            &format!("$.migration_groups[{i}]"),
        );
    }
    for (i, vm) in plan_val["vms"].as_array().unwrap().iter().enumerate() {
        check_object_against_schema(vm, &defs["VmPlan"], &schema, &format!("$.vms[{i}]"));
        check_object_against_schema(
            &vm["target_config"],
            &defs["VmTargetConfig"],
            &schema,
            &format!("$.vms[{i}].target_config"),
        );
        for (di, d) in vm["disks"].as_array().unwrap().iter().enumerate() {
            check_object_against_schema(
                d,
                &defs["SourceDisk"],
                &schema,
                &format!("$.vms[{i}].disks[{di}]"),
            );
        }
        for (ni, n) in vm["nics"].as_array().unwrap().iter().enumerate() {
            check_object_against_schema(
                n,
                &defs["SourceNic"],
                &schema,
                &format!("$.vms[{i}].nics[{ni}]"),
            );
        }
    }
    for (i, d) in plan_val["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        check_object_against_schema(
            d,
            &defs["Diagnostic"],
            &schema,
            &format!("$.diagnostics[{i}]"),
        );
    }
}

/// Phase 3: Ein Plan mit allen neuen optionalen Feldern muss den Vertrag einhalten,
/// den Secret-Scanner passieren und verlustfrei durch Export/Import laufen.
#[test]
fn cluster_plan_with_phase3_fields_matches_json_schema_v1_contract() {
    let schema_raw = std::fs::read_to_string(schema_path()).expect("read schema");
    let schema: Value = serde_json::from_str(&schema_raw).expect("parse schema");
    let defs = schema.get("$defs").and_then(Value::as_object).unwrap();

    let mut plan = sample_cluster_plan();
    let result = solve_placement(&plan);
    apply_placement(&mut plan, &result);
    assert!(plan
        .vms
        .iter()
        .all(|v| v.target_config.target_node.is_some()));

    let exported = export_plan_json(&plan).expect("export cluster plan (Secret-Scan)");
    let reimported = parse_plan_json(&exported).expect("reimport cluster plan");
    assert_eq!(reimported.cluster_placement, plan.cluster_placement);
    assert_eq!(reimported.placement_rules, plan.placement_rules);
    assert_eq!(reimported.ha_policy, plan.ha_policy);
    assert_eq!(reimported.cutover_planning, plan.cutover_planning);

    let v: Value = serde_json::to_value(&reimported).unwrap();
    check_object_against_schema(&v, &schema, &schema, "$");
    for key in [
        "cluster_placement",
        "placement_rules",
        "ha_policy",
        "cutover_planning",
    ] {
        assert!(v.get(key).is_some(), "{key} fehlt im serialisierten Plan");
    }
    let cp = &v["cluster_placement"];
    check_object_against_schema(
        cp,
        &defs["ClusterPlacementConfig"],
        &schema,
        "$.cluster_placement",
    );
    for (i, n) in cp["nodes"].as_array().unwrap().iter().enumerate() {
        check_object_against_schema(
            n,
            &defs["PlacementNode"],
            &schema,
            &format!("$.cluster_placement.nodes[{i}]"),
        );
    }
    for (i, r) in v["placement_rules"].as_array().unwrap().iter().enumerate() {
        check_object_against_schema(
            r,
            &defs["PlacementRule"],
            &schema,
            &format!("$.placement_rules[{i}]"),
        );
    }
    check_object_against_schema(&v["ha_policy"], &defs["HaPolicy"], &schema, "$.ha_policy");
    for (i, m) in v["ha_policy"]["host_mapping"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        check_object_against_schema(
            m,
            &defs["HostMapping"],
            &schema,
            &format!("$.ha_policy.host_mapping[{i}]"),
        );
    }
    check_object_against_schema(
        &v["cutover_planning"],
        &defs["CutoverPlanningSettings"],
        &schema,
        "$.cutover_planning",
    );
    for (i, vm) in v["vms"].as_array().unwrap().iter().enumerate() {
        check_object_against_schema(vm, &defs["VmPlan"], &schema, &format!("$.vms[{i}]"));
        check_object_against_schema(
            &vm["ha"],
            &defs["VmHaSettings"],
            &schema,
            &format!("$.vms[{i}].ha"),
        );
    }
    assert!(v["vms"]
        .as_array()
        .unwrap()
        .iter()
        .any(|vm| vm.get("change_tracking_enabled").is_some()));
}

fn check_object_against_schema(val: &Value, obj_schema: &Value, _root: &Value, path: &str) {
    let obj = val
        .as_object()
        .unwrap_or_else(|| panic!("{path} muss JSON-Objekt sein"));
    let props = obj_schema
        .get("properties")
        .and_then(Value::as_object)
        .unwrap_or_else(|| panic!("{path}: Schema hat keine properties"));

    if let Some(required) = obj_schema.get("required").and_then(Value::as_array) {
        for req in required {
            let key = req.as_str().unwrap();
            assert!(
                obj.contains_key(key),
                "{path}: Pflichtfeld '{key}' fehlt in serialisiertem Rust-Objekt"
            );
        }
    }

    let allowed: HashSet<&str> = props.keys().map(String::as_str).collect();
    for key in obj.keys() {
        assert!(
            allowed.contains(key.as_str()),
            "{path}: Feld '{key}' existiert nicht im JSON-Schema (additionalProperties: false)"
        );
        if let Some(enum_vals) = props[key].get("enum").and_then(Value::as_array) {
            let v = &obj[key];
            assert!(
                enum_vals.contains(v),
                "{path}.{key}: Wert {v} ist nicht im Schema-Enum {enum_vals:?}"
            );
        }
    }
}
