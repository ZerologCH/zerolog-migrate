use crate::models::MigrationPlan;

/// Neutralisiert Spreadsheet Formula Injection fuer CSV-Zellen.
/// Werte, die mit `=`, `+`, `-`, `@`, `\t` oder `\r` beginnen (auch nach fuehrenden Leerzeichen),
/// werden deterministisch mit einem fuehrenden Apostroph `'` versehen.
pub fn sanitize_csv_cell(value: &str) -> String {
    if value.is_empty() {
        return String::new();
    }
    let first_raw = value.chars().next().unwrap_or('\0');
    let first_trimmed = value.trim_start_matches(' ').chars().next().unwrap_or('\0');
    let dangerous = matches!(first_raw, '=' | '+' | '-' | '@' | '\t' | '\r')
        || matches!(first_trimmed, '=' | '+' | '-' | '@' | '\t' | '\r');

    if dangerous {
        format!("'{value}")
    } else {
        value.to_string()
    }
}

/// Exportiert eine Inventar-Uebersicht als CSV mit Spreadsheet-Formula-Injection-Schutz.
pub fn export_inventory_csv(plan: &MigrationPlan) -> String {
    let mut writer = csv::WriterBuilder::new().from_writer(Vec::new());

    let _ = writer.write_record([
        "stable_id",
        "name",
        "selected",
        "power_state",
        "guest_os",
        "guest_os_family",
        "vcpus",
        "memory_mib",
        "firmware",
        "disk_count",
        "virtual_disk_gb",
        "used_disk_gb",
        "nic_count",
        "target_node",
        "target_vmid",
        "special_workload",
    ]);

    for vm in &plan.vms {
        let vcpus = vm
            .total_vcpus()
            .map(|v| v.to_string())
            .unwrap_or_else(|| "unbekannt".to_string());
        let mem_mib = vm
            .effective_memory_bytes()
            .map(|b| (b / (1024 * 1024)).to_string())
            .unwrap_or_else(|| "unbekannt".to_string());

        let mut known_virt = false;
        let mut total_virt_bytes = 0u64;
        let mut known_used = false;
        let mut total_used_bytes = 0u64;

        for disk in &vm.disks {
            if let Some(v) = disk.effective_virtual_size_bytes() {
                known_virt = true;
                total_virt_bytes = total_virt_bytes.saturating_add(v);
            }
            if let Some(u) = disk.used_bytes {
                known_used = true;
                total_used_bytes = total_used_bytes.saturating_add(u);
            }
        }

        let virt_gb = if known_virt {
            format!("{:.2}", total_virt_bytes as f64 / 1_000_000_000.0)
        } else {
            "unbekannt".to_string()
        };
        let used_gb = if known_used {
            format!("{:.2}", total_used_bytes as f64 / 1_000_000_000.0)
        } else {
            "unbekannt".to_string()
        };

        let row = [
            sanitize_csv_cell(&vm.stable_id),
            sanitize_csv_cell(&vm.name),
            sanitize_csv_cell(if vm.selected { "true" } else { "false" }),
            sanitize_csv_cell(&format!("{:?}", vm.power_state).to_ascii_lowercase()),
            sanitize_csv_cell(vm.guest_os.as_deref().unwrap_or("unbekannt")),
            sanitize_csv_cell(&format!("{:?}", vm.guest_os_family).to_ascii_lowercase()),
            sanitize_csv_cell(&vcpus),
            sanitize_csv_cell(&mem_mib),
            sanitize_csv_cell(&format!("{:?}", vm.firmware).to_ascii_lowercase()),
            sanitize_csv_cell(&vm.disks.len().to_string()),
            sanitize_csv_cell(&virt_gb),
            sanitize_csv_cell(&used_gb),
            sanitize_csv_cell(&vm.nics.len().to_string()),
            sanitize_csv_cell(vm.target_config.target_node.as_deref().unwrap_or("")),
            sanitize_csv_cell(
                &vm.target_config
                    .vmid
                    .map(|id| id.to_string())
                    .unwrap_or_default(),
            ),
            sanitize_csv_cell(&format!("{:?}", vm.special_workload).to_ascii_lowercase()),
        ];

        let _ = writer.write_record(row);
    }

    let bytes = writer.into_inner().unwrap_or_default();
    String::from_utf8(bytes).unwrap_or_default()
}
