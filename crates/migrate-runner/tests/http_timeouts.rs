//! Regression (Phase-3-Lab): Der HTTP-Client darf lange Transfers (NFC-Download grosser Disks,
//! PVE-Upload) nicht per Gesamt-Timeout abbrechen, muss haengende Verbindungen aber erkennen.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;
use std::time::Duration;

use migrate_runner::security::TlsPinPolicy;

/// Liefert eine HTTP/1.1-Antwort in `chunks` Teilen mit `gap` Pause dazwischen.
fn serve_slow(chunks: usize, gap: Duration) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut buf = [0u8; 1024];
        let _ = s.read(&mut buf);
        let body_len = chunks * 1024;
        let _ = s.write_all(
            format!("HTTP/1.1 200 OK\r\nContent-Length: {body_len}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        );
        for _ in 0..chunks {
            if s.write_all(&[0x5au8; 1024]).is_err() {
                return;
            }
            let _ = s.flush();
            thread::sleep(gap);
        }
    });
    format!("http://{addr}/disk.vmdk")
}

#[tokio::test]
async fn long_streaming_body_is_not_cut_by_total_timeout() {
    // 12 x 250 ms = 3 s Gesamtdauer bei 1 s Timeout: muss vollstaendig ankommen.
    let url = serve_slow(12, Duration::from_millis(250));
    let client = TlsPinPolicy::SystemRoots
        .build_http_client(Duration::from_secs(1))
        .unwrap();
    let body = client.get(url).send().await.unwrap().bytes().await.unwrap();
    assert_eq!(body.len(), 12 * 1024);
}

#[tokio::test]
async fn stalled_body_still_times_out() {
    // 2,5 s Funkstille zwischen zwei Bloecken bei 1 s Lese-Timeout: muss abbrechen.
    let url = serve_slow(2, Duration::from_millis(2500));
    let client = TlsPinPolicy::SystemRoots
        .build_http_client(Duration::from_secs(1))
        .unwrap();
    let res = async { client.get(url).send().await?.bytes().await }.await;
    assert!(
        res.is_err(),
        "haengender Datenstrom muss per Lese-Timeout abbrechen"
    );
}
