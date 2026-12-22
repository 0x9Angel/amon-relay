// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
// Copyright (C) 2026 0x9Angel.

use std::net::{SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use crypto_gotham::header::{
    derive_route_secrets, flag, mode, wrap_header, RoutingRecord, HEADER_LEN, TRAILER_LEN,
};
use crypto_gotham::PACKET_SIZE;
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use tokio::sync::{mpsc, Mutex};
use x25519_dalek::{PublicKey, StaticSecret};

use super::next_hops::{NextHops, UNPROVEN_PER_ADDRESS, UNPROVEN_PER_SOURCE};
use super::simnet::SimNet;
use super::ConnectionPool;
use crate::process::Relay;
use crate::transport::{forward_packet, serve_connection, DeliveryHandler};
use crate::StaticKey;

const CLIENT: &str = "81.2.69.142";
const RELAY: &str = "84.235.232.196:9102";

fn clamped(rng: &mut ChaCha20Rng) -> [u8; 32] {
    let mut sk = [0u8; 32];
    rng.fill_bytes(&mut sk);
    sk[0] &= 248;
    sk[31] &= 127;
    sk[31] |= 64;
    sk
}

fn public(sk: &[u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(*sk)).to_bytes()
}

struct Host {
    addr: SocketAddrV4,
    pk: [u8; 32],
    delivered: mpsc::UnboundedReceiver<Vec<u8>>,
    hops: Arc<NextHops>,
}

fn host(net: &SimNet, rng: &mut ChaCha20Rng, addr: &str) -> Host {
    let addr: SocketAddrV4 = addr.parse().unwrap();
    let sk = clamped(rng);
    let (tx, delivered) = mpsc::unbounded_channel();
    let handler: DeliveryHandler = Arc::new(move |_hop, payload| {
        let _ = tx.send(payload);
    });
    let server = net.listen(SocketAddr::V4(addr));
    let hops = Arc::new(NextHops::public_only());
    hops.add_own(SocketAddr::V4(addr));
    let pool = Arc::new(
        ConnectionPool::new(net.dial_from((*addr.ip()).into()), StaticKey::new(&sk))
            .with_connect_timeout(Duration::from_secs(1))
            .with_next_hops(Arc::clone(&hops)),
    );
    let relay = Arc::new(Mutex::new(Relay::new(
        sk,
        10_000,
        Duration::from_secs(60),
        0,
    )));
    tokio::spawn(async move {
        while let Some(incoming) = server.accept().await {
            let (relay, pool, handler) = (relay.clone(), pool.clone(), handler.clone());
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await {
                    let _ = serve_connection(conn, StaticKey::new(&sk), relay, pool, Some(handler))
                        .await;
                }
            });
        }
    });
    Host {
        addr,
        pk: public(&sk),
        delivered,
        hops,
    }
}

fn onion(rng: &mut ChaCha20Rng, first: [u8; 32], then: &[(SocketAddrV4, [u8; 32])]) -> Vec<u8> {
    let keys: Vec<[u8; 32]> = std::iter::once(first)
        .chain(then.iter().map(|(_, pk)| *pk))
        .collect();
    let (alphas, sub_keys) = derive_route_secrets(rng, &keys).unwrap();
    let mut records: Vec<RoutingRecord> = then
        .iter()
        .map(|(addr, pk)| RoutingRecord {
            next_ipv4: addr.ip().octets(),
            next_port: addr.port(),
            next_node_id: *pk,
            delay_micros: 1,
            ..RoutingRecord::default()
        })
        .collect();
    records.push(RoutingRecord {
        flag: flag::IS_LAST_HOP,
        delay_micros: 1,
        ..RoutingRecord::default()
    });
    let mut trailer = [0u8; TRAILER_LEN];
    rng.fill_bytes(&mut trailer);
    let header = wrap_header(rng, mode::BALANCED, &alphas, &sub_keys, &records, trailer).unwrap();
    let mut packet = vec![0u8; PACKET_SIZE];
    packet[..HEADER_LEN].copy_from_slice(&header.encode());
    for sub in sub_keys.iter().rev() {
        crypto_gotham::lioness::encrypt(&sub.k_payload, &mut packet[HEADER_LEN..]);
    }
    packet
}

async fn send(net: &SimNet, rng: &mut ChaCha20Rng, from: &str, to: &Host, packet: &[u8]) {
    let client = net.dial_from(from.parse().unwrap());
    forward_packet(
        &client,
        SocketAddr::V4(to.addr),
        &to.pk,
        &clamped(rng),
        packet,
    )
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_dials_no_inside_address_and_not_itself() {
    let net = SimNet::new();
    let mut rng = ChaCha20Rng::seed_from_u64(0x0202);
    let relay = host(&net, &mut rng, RELAY);
    for named in [
        "127.0.0.1:53",
        "10.0.0.1:443",
        "192.168.1.1:443",
        "169.254.169.254:80",
        RELAY,
        "93.184.216.34:443",
    ] {
        let packet = onion(&mut rng, relay.pk, &[(named.parse().unwrap(), [7u8; 32])]);
        send(&net, &mut rng, CLIENT, &relay, &packet).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let dialled = net.dialled_from("84.235.232.196".parse().unwrap());
    assert_eq!(
        dialled.into_iter().collect::<Vec<_>>(),
        vec!["93.184.216.34:443".parse::<SocketAddr>().unwrap()]
    );
    let refused = relay.hops.take_refused();
    assert_eq!((refused.not_public, refused.own_address), (4, 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn silent_addresses_are_dialled_only_within_the_budget() {
    let net = SimNet::new();
    let mut rng = ChaCha20Rng::seed_from_u64(0x0203);
    let relay = host(&net, &mut rng, RELAY);
    let victim: SocketAddrV4 = "93.184.216.34:443".parse().unwrap();
    for _ in 0..20u8 {
        let stranger = public(&clamped(&mut rng));
        let packet = onion(&mut rng, relay.pk, &[(victim, stranger)]);
        send(&net, &mut rng, CLIENT, &relay, &packet).await;
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(
        relay.hops.take_refused().over_budget,
        u64::from(20 - UNPROVEN_PER_ADDRESS)
    );
    for n in 0..60u8 {
        let named = SocketAddrV4::new([93, 184, 217, n].into(), 443);
        let packet = onion(&mut rng, relay.pk, &[(named, [7u8; 32])]);
        send(&net, &mut rng, CLIENT, &relay, &packet).await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let addresses = net.dialled_from("84.235.232.196".parse().unwrap()).len();
    assert!(
        addresses <= UNPROVEN_PER_SOURCE as usize,
        "{addresses} addresses dialled"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_relays_still_carry_every_packet_to_the_last_one() {
    let net = SimNet::new();
    let mut rng = ChaCha20Rng::seed_from_u64(0x0204);
    let entry = host(&net, &mut rng, RELAY);
    let mix = host(&net, &mut rng, "84.235.233.41:9102");
    let mut exit = host(&net, &mut rng, "84.235.233.41:9103");
    let total = 4 * UNPROVEN_PER_ADDRESS;
    for _ in 0..total {
        let route = [(mix.addr, mix.pk), (exit.addr, exit.pk)];
        let packet = onion(&mut rng, entry.pk, &route);
        send(&net, &mut rng, CLIENT, &entry, &packet).await;
    }
    for n in 0..total {
        let got = tokio::time::timeout(Duration::from_secs(10), exit.delivered.recv()).await;
        assert!(got.is_ok_and(|p| p.is_some()), "packet {n} never arrived");
    }
    assert_eq!(entry.hops.take_refused(), Default::default());
    assert_eq!(mix.hops.take_refused(), Default::default());
}
