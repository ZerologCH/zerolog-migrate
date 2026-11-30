use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::fs::{self, File};
use tokio::io::AsyncWriteExt;

use crate::error::{RunnerError, MIG_STOR_GUARD_PATH_UNSAFE};
use crate::providers::traits::{ExportDiskDescriptor, ExportLease, SourceExport};
use crate::security::{ensure_no_traversal_or_symlink, StoragePathGuard};

/// Token-Bucket-Bandbreitenbegrenzer in Bytes pro Sekunde.
/// Umrechnung: `1 Mbit/s = 125_000 Bytes/s`.
#[derive(Debug)]
pub struct TokenBucketLimiter {
    bytes_per_sec: f64,
    capacity: f64,
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucketLimiter {
    /// Erzeugt einen Begrenzer aus `bandwidth_limit_mbps` (Mbit/s -> Bytes/s).
    pub fn from_mbps(mbps: u32) -> Self {
        let bps = (mbps as u64).saturating_mul(125_000).max(1) as f64;
        // Burst-Kapazitaet maximal 1 Sekunde (mind. 64 KiB)
        let cap = bps.max(64.0 * 1024.0);
        Self {
            bytes_per_sec: bps,
            capacity: cap,
            tokens: cap,
            last_refill: Instant::now(),
        }
    }

    pub fn bytes_per_sec(&self) -> u64 {
        self.bytes_per_sec as u64
    }

    /// Reserviert `bytes` aus dem Bucket und wartet asynchron, falls noetig.
    pub async fn acquire(&mut self, bytes: usize) {
        let needed = bytes as f64;
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.bytes_per_sec).min(self.capacity);
        self.last_refill = now;

        if self.tokens >= needed {
            self.tokens -= needed;
            return;
        }

        let deficit = needed - self.tokens;
        let wait_secs = deficit / self.bytes_per_sec;
        self.tokens = 0.0;
        if wait_secs > 0.0 {
            tokio::time::sleep(Duration::from_secs_f64(wait_secs)).await;
        }
        self.last_refill = Instant::now();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagedDiskResult {
    pub device_key: String,
    pub final_path: PathBuf,
    pub bytes_written: u64,
    pub sha256: String,
    pub elapsed_ms: u64,
    pub heartbeats_sent: u32,
}

/// Streamt eine Quell-Disk in `<staging_dir>/<name>.vmdk.partial`, berechnet laufend SHA-256,
/// sendet periodische `HttpNfcLeaseProgress`-Heartbeats, prueft die Byte-Laenge und benennt
/// erst nach vollstaendiger Verifikation atomar nach `<name>.vmdk` um.
#[allow(clippy::too_many_arguments)]
pub async fn stream_disk_to_staging<E: SourceExport + ?Sized>(
    exporter: &E,
    lease: &ExportLease,
    disk: &ExportDiskDescriptor,
    staging_dir: &Path,
    file_stem_name: &str,
    bandwidth_limit_mbps: Option<u32>,
    storage_guard: Option<&StoragePathGuard>,
    heartbeat_interval: Duration,
) -> Result<StagedDiskResult, RunnerError> {
    if file_stem_name.is_empty()
        || file_stem_name.contains('/')
        || file_stem_name.contains('\\')
        || file_stem_name.contains("..")
    {
        return Err(RunnerError::coded(
            MIG_STOR_GUARD_PATH_UNSAFE,
            format!("Unsicherer Staging-Dateiname '{file_stem_name}' blockiert."),
            None,
            StatusCode::BAD_REQUEST,
        ));
    }

    fs::create_dir_all(staging_dir).await?;
    ensure_no_traversal_or_symlink(staging_dir)?;

    let final_name = if file_stem_name.ends_with(".vmdk") {
        file_stem_name.to_string()
    } else {
        format!("{file_stem_name}.vmdk")
    };
    let partial_name = format!("{final_name}.partial");
    let final_path = staging_dir.join(&final_name);
    let partial_path = staging_dir.join(&partial_name);

    if let Some(guard) = storage_guard {
        guard.check_write_target(None, Some(staging_dir), Some(&partial_path))?;
        guard.check_write_target(None, Some(staging_dir), Some(&final_path))?;
    }

    let start = Instant::now();
    let mut stream = exporter.open_disk_stream(lease, disk).await?;
    let mut file = File::create(&partial_path).await?;
    let mut hasher = Sha256::new();
    let mut bytes_written = 0u64;
    let mut limiter = bandwidth_limit_mbps.map(TokenBucketLimiter::from_mbps);
    let mut last_hb = Instant::now();
    let mut heartbeats_sent = 0u32;

    // Multi-Disk-Fortschritt ueber die gesamte Export-Lease monoton im Bereich 1..=99 verteilen,
    // da ESXi 7.0+ bei ruecklaeufigen oder erneuten Prozentwerten nach 100 mit
    // `InvalidArgument: percent` abbricht.
    let total_disks = lease.disks.len().max(1);
    let disk_idx = lease
        .disks
        .iter()
        .position(|d| d.device_key == disk.device_key && d.url == disk.url)
        .unwrap_or(0);
    let pct_start = ((disk_idx * 98) / total_disks).clamp(1, 98) as u8;
    let pct_end = (((disk_idx + 1) * 98) / total_disks).clamp(pct_start as usize, 99) as u8;
    let mut last_pct = pct_start;

    // Initialer Heartbeat zu Beginn des Disk-Streams
    exporter.heartbeat(lease, pct_start).await?;
    heartbeats_sent += 1;

    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res?;
        if let Some(ref mut lim) = limiter {
            lim.acquire(chunk.len()).await;
        }
        file.write_all(&chunk).await?;
        hasher.update(&chunk);
        bytes_written = bytes_written.saturating_add(chunk.len() as u64);

        if last_hb.elapsed() >= heartbeat_interval {
            let span = u64::from(pct_end.saturating_sub(pct_start));
            let pct = match disk.expected_bytes {
                Some(exp) if exp > 0 && span > 0 => {
                    let delta = (bytes_written.saturating_mul(span)) / exp;
                    (u64::from(pct_start) + delta).min(u64::from(pct_end)) as u8
                }
                _ => pct_start.saturating_add((pct_end - pct_start) / 2),
            }
            .max(last_pct);
            last_pct = pct;
            exporter.heartbeat(lease, pct).await?;
            heartbeats_sent += 1;
            last_hb = Instant::now();
        }
    }

    file.flush().await?;
    file.sync_all().await?;
    drop(file);

    // Byte-Laenge pruefen (bei Abweichung bleibt .partial stehen und es erfolgt kein Rename!)
    if let Some(expected) = disk.expected_bytes {
        if bytes_written != expected {
            return Err(RunnerError::Provider(format!(
                "Export-Groessenabweichung fuer Disk '{}': erwartet {expected} Bytes, geschrieben {bytes_written} Bytes (.partial belassen).",
                disk.device_key
            )));
        }
    }

    let sha256 = hex::encode(hasher.finalize());

    // Atomares Umbenennen erst nach vollstaendiger Verifikation
    fs::rename(&partial_path, &final_path).await?;

    let final_disk_pct = pct_end.max(last_pct);
    exporter.heartbeat(lease, final_disk_pct).await?;
    heartbeats_sent += 1;

    Ok(StagedDiskResult {
        device_key: disk.device_key.clone(),
        final_path,
        bytes_written,
        sha256,
        elapsed_ms: start.elapsed().as_millis() as u64,
        heartbeats_sent,
    })
}
