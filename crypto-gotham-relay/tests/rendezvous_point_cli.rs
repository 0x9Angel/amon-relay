// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
// Copyright (C) 2026 0x9Angel.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Output};
use std::time::Duration;

use crypto_gotham::directory::{DirectoryDoc, RelayDescriptor, RelayTier, SignedDirectory};
use ed25519_dalek::SigningKey;

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn relay(n: u8, addr: &str) -> RelayDescriptor {
    RelayDescriptor {
        id_pubkey_hex: hex::encode([n; 32]),
        kem_pubkey_hex: hex::encode([n.wrapping_add(100); 32]),
        addr: addr.to_string(),
        tier: RelayTier::Entry,
        country: None,
        asn: None,
        operator: Some(format!("op{n}")),
        uptime_pct: None,
        mailbox: false,
        rendezvous: None,
        rendezvous_capable: true,
    }
}

fn serve(signer: u8, relays: Vec<RelayDescriptor>) -> String {
    let doc = DirectoryDoc::new(relays, Duration::from_secs(3600)).unwrap();
    let body = SignedDirectory::sign(doc, &key(signer))
        .unwrap()
        .to_json_pretty()
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        while let Ok((mut sock, _)) = listener.accept() {
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf);
            let _ = write!(
                sock,
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    url
}

fn pin(url: &str, signer: u8) -> String {
    format!(
        "{url}@{}",
        hex::encode(key(signer).verifying_key().to_bytes())
    )
}

fn run(authorities: &[String], quorum: &str) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_gotham-relay"));
    cmd.arg("rendezvous-point");
    for a in authorities {
        cmd.arg("--authority").arg(a);
    }
    cmd.args(["--quorum", quorum]);
    cmd.env("RUST_LOG", "trace");
    cmd.output().expect("the relay binary runs")
}

#[test]
fn the_installer_gets_the_relay_two_pinned_authorities_signed_and_nothing_else() {
    let shared = relay(2, "84.235.232.196:9102");
    let first = serve(1, vec![relay(1, "144.24.205.188:9101"), shared.clone()]);
    let second = serve(2, vec![shared]);
    let third = serve(3, vec![]);
    let out = run(&[pin(&first, 1), pin(&second, 2), pin(&third, 3)], "2");
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("{} 84.235.232.196:9102\n", hex::encode([102u8; 32]))
    );
}

#[test]
fn a_directory_the_pinned_key_did_not_sign_yields_no_point_and_a_failing_exit() {
    let planted = relay(66, "198.51.100.66:443");
    let first = serve(7, vec![planted.clone()]);
    let second = serve(8, vec![planted]);
    let out = run(&[pin(&first, 1), pin(&second, 2)], "2");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("rendezvous-point:"));
}

#[test]
fn a_malformed_pin_and_an_unmeetable_quorum_stop_the_installer_before_any_request() {
    let url = serve(1, vec![relay(1, "144.24.205.188:9101")]);
    for authorities in [
        vec![url.clone()],
        vec![format!("{url}@abcd")],
        vec![pin(&url, 1)],
    ] {
        let out = run(&authorities, "2");
        assert_eq!(out.status.code(), Some(1), "{authorities:?}: {out:?}");
        assert!(out.stdout.is_empty());
    }
}
