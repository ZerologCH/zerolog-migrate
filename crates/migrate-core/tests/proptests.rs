use proptest::prelude::*;

use migrate_core::generators::posix_single_quote;
use migrate_core::parsers::{parse_rvtools_csv_single, parse_vmx, sanitize_csv_cell, ParserLimits};
use migrate_core::plan::{
    compute_plan_digest, export_plan_json, parse_plan_json, sample_inventory_plan,
};

proptest! {
    #[test]
    fn csv_formula_sanitizer_always_neutralizes_dangerous_prefixes(
        prefix in prop::sample::select(vec!["=", "+", "-", "@", "\t", "\r", "  =", " +", " -", " @"]),
        rest in "[A-Za-z0-9_()/ ]{0,40}"
    ) {
        let input = format!("{prefix}{rest}");
        let sanitized = sanitize_csv_cell(&input);
        prop_assert!(sanitized.starts_with('\''), "nicht neutralisiert: {sanitized:?}");
        prop_assert_eq!(&sanitized[1..], input.as_str());
    }

    #[test]
    fn csv_formula_sanitizer_keeps_safe_alphanumeric_unchanged(
        s in "[A-Za-z0-9][A-Za-z0-9._ -]{0,40}"
    ) {
        prop_assert_eq!(sanitize_csv_cell(&s), s);
    }

    #[test]
    fn vmx_parser_never_panics_on_arbitrary_input(raw in "\\PC{0,512}") {
        let _ = parse_vmx(&raw, &ParserLimits::default());
    }

    #[test]
    fn rvtools_csv_parser_never_panics_on_arbitrary_bytes(data in prop::collection::vec(any::<u8>(), 0..512)) {
        let _ = parse_rvtools_csv_single("vInfo.csv", &data, &ParserLimits::default());
    }

    #[test]
    fn plan_roundtrip_and_digest_are_deterministic(
        vm_suffix in "[a-z0-9]{1,12}",
        mem_gib in 1u64..128u64,
        cores in 1u32..32u32,
    ) {
        let mut plan = sample_inventory_plan();
        plan.vms[0].name = format!("prop-vm-{vm_suffix}");
        plan.vms[0].memory_bytes = Some(mem_gib * 1024 * 1024 * 1024);
        plan.vms[0].memory_mb = Some(mem_gib * 1024);
        plan.vms[0].cpu_cores_per_socket = Some(cores);

        let digest_before = compute_plan_digest(&plan);
        let exported = export_plan_json(&plan).expect("export");
        let reparsed = parse_plan_json(&exported).expect("reparse");
        let digest_after = compute_plan_digest(&reparsed);

        prop_assert_eq!(digest_before, digest_after);
        prop_assert_eq!(&reparsed.vms[0].name, &plan.vms[0].name);
        prop_assert_eq!(reparsed.vms[0].memory_bytes, plan.vms[0].memory_bytes);
    }

    #[test]
    fn posix_single_quote_never_leaves_unescaped_single_quote(input in "\\PC{0,100}") {
        let quoted = posix_single_quote(&input);
        prop_assert!(quoted.starts_with('\''));
        prop_assert!(quoted.ends_with('\''));
        // Remove outer quotes and valid '\'' escape sequences; no bare single quote may remain.
        let inner = &quoted[1..quoted.len() - 1];
        let stripped = inner.replace("'\\''", "");
        prop_assert!(!stripped.contains('\''));
    }
}
