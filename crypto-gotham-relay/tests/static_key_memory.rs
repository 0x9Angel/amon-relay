// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
// Copyright (C) 2026 0x9Angel.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crypto_gotham::PACKET_SIZE;
use crypto_gotham_relay::transport::{
    build_client_endpoint, build_server_endpoint, probe_relay_liveness, probe_rendezvous_hosting,
    querier_keys,
};
use crypto_gotham_relay::{serve_endpoint_with_services_shared, ConnectionPool, Relay, StaticKey};
use rand::RngCore;
use tokio::sync::Mutex;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

struct FreedMemoryProbe;

static ARMED: AtomicBool = AtomicBool::new(false);
static NEEDLE: [AtomicU8; 32] = [const { AtomicU8::new(0) }; 32];
static FREED_COPIES: AtomicUsize = AtomicUsize::new(0);

fn holds_needle(block: &[u8]) -> bool {
    let needle: [u8; 32] = std::array::from_fn(|i| NEEDLE[i].load(Ordering::Relaxed));
    block.windows(32).any(|w| w == needle)
}

unsafe impl GlobalAlloc for FreedMemoryProbe {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        System.alloc(layout)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        System.alloc_zeroed(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ARMED.load(Ordering::SeqCst)
            && holds_needle(std::slice::from_raw_parts(ptr, layout.size()))
        {
            FREED_COPIES.fetch_add(1, Ordering::SeqCst);
        }
        System.dealloc(ptr, layout)
    }
}

#[global_allocator]
static PROBE: FreedMemoryProbe = FreedMemoryProbe;

fn clamped_key() -> Zeroizing<[u8; 32]> {
    let mut sk = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(&mut sk[..]);
    sk[0] &= 248;
    sk[31] &= 127;
    sk[31] |= 64;
    sk
}

fn public_of(sk: &[u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(*sk)).to_bytes()
}

async fn until<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    while !check().await {
        assert!(
            std::time::Instant::now() < deadline,
            "never happened: {what}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn serve_then_stop(node_sk: &[u8; 32]) {
    crypto_gotham_relay::init_crypto();
    let node_pk = public_of(node_sk);
    let host_sk = clamped_key();
    let host_pk = public_of(&host_sk);
    let pop_sk = clamped_key();

    let host_endpoint = build_server_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
    let host_addr = host_endpoint.local_addr().unwrap();
    let host = tokio::spawn(serve_endpoint_with_services_shared(
        host_endpoint.clone(),
        StaticKey::new(&host_sk),
        Arc::new(Mutex::new(Relay::with_identity(
            &host_sk,
            64,
            Duration::from_secs(60),
            0,
        ))),
        None,
        None,
        None,
        Some(querier_keys(Some(public_of(&pop_sk)))),
    ));

    let node_key = StaticKey::new(node_sk);
    let node_endpoint = build_server_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
    let node_addr = node_endpoint.local_addr().unwrap();
    let node = tokio::spawn(serve_endpoint_with_services_shared(
        node_endpoint.clone(),
        node_key.clone(),
        Arc::new(Mutex::new(Relay::with_identity(
            node_sk,
            64,
            Duration::from_secs(60),
            0,
        ))),
        None,
        None,
        None,
        None,
    ));
    let (tunnel_tx, _tunnel_rx) = tokio::sync::mpsc::channel(8);
    let rendezvous = tokio::spawn(crypto_gotham_relay::rendezvous::run_rendezvous_client(
        host_addr,
        host_pk,
        node_key.clone(),
        tunnel_tx,
    ));
    let pool = ConnectionPool::new(build_client_endpoint().unwrap(), node_key.clone());

    until("the host carries the node's tunnel", || async {
        probe_rendezvous_hosting(
            host_addr,
            &host_pk,
            &pop_sk,
            &node_pk,
            Duration::from_secs(2),
        )
        .await
        .unwrap_or(false)
    })
    .await;
    probe_relay_liveness(node_addr, &node_pk, &clamped_key(), Duration::from_secs(2))
        .await
        .expect("the node answers with its static key");
    pool.send(host_addr, host_pk, &[0u8; PACKET_SIZE])
        .await
        .expect("the node opens a pooled connection with its static key");

    node_key.wipe();
    node_endpoint.close(0u32.into(), b"");
    node.abort();
    rendezvous.abort();
    drop(pool);
    let _ = node.await;
    let _ = rendezvous.await;
    host_endpoint.close(0u32.into(), b"");
    host.abort();
    let _ = host.await;
}

fn freed_blocks_holding_the_key_after_one_node_run() -> usize {
    let node_sk = clamped_key();
    for (slot, byte) in NEEDLE.iter().zip(node_sk.iter()) {
        slot.store(*byte, Ordering::SeqCst);
    }
    FREED_COPIES.store(0, Ordering::SeqCst);
    ARMED.store(true, Ordering::SeqCst);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(serve_then_stop(&node_sk));
    drop(runtime);
    ARMED.store(false, Ordering::SeqCst);
    FREED_COPIES.load(Ordering::SeqCst)
}

const RUNS_TO_FIND_A_CLEAN_ONE: usize = 8;

#[test]
fn a_stopped_node_leaves_no_holder_that_keeps_a_copy_of_its_static_key_in_freed_memory() {
    let mut blocks_per_run = Vec::new();
    while blocks_per_run.len() < RUNS_TO_FIND_A_CLEAN_ONE && blocks_per_run.last() != Some(&0) {
        blocks_per_run.push(freed_blocks_holding_the_key_after_one_node_run());
    }
    assert_eq!(
        blocks_per_run.last(),
        Some(&0),
        "every run freed blocks with the static key still in them, so a holder keeps its own \
         copy: {blocks_per_run:?}"
    );
}
