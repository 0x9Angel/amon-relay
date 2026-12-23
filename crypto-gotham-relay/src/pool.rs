// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
// Copyright (C) 2026 0x9Angel.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use crypto_gotham::source::SourceKey;
use quinn::{Connection, Endpoint, RecvStream, SendStream};
use snow::TransportState;
use tokio::sync::Mutex;
use tracing::debug;

use crate::static_key::StaticKey;
use crate::transport::{
    connect_relay, noise_initiator_handshake, write_noise_frame, Label, Service, TransportError,
};

pub mod next_hops;

use next_hops::NextHops;

#[cfg(test)]
mod forwarding_tests;
#[cfg(test)]
pub(crate) mod simnet;

pub const DEFAULT_MAX_SIZE: usize = 128;

pub const DEFAULT_IDLE_TTL: Duration = Duration::from_secs(300);

pub const DEFAULT_SEND_TIMEOUT: Duration = Duration::from_secs(5);

pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub const DEFAULT_MAX_PENDING_PER_PEER: usize = 512;

pub const DEFAULT_MAX_QUEUED_PACKETS: usize = 65_536;

pub const DEFAULT_MAX_QUEUED_PER_SOURCE: usize = 4_096;

type PoolKey = (SocketAddr, [u8; 32]);

struct PooledConnection {
    conn: Connection,
    send: Mutex<SendStream>,
    #[allow(dead_code)]
    recv: RecvStream,
    noise: Mutex<TransportState>,
    last_used: Mutex<Instant>,
    dead: AtomicBool,
}

impl PooledConnection {
    async fn send_packet(&self, packet: &[u8], limit: Duration) -> Result<(), TransportError> {
        if self.dead.load(Ordering::Acquire) {
            return Err(TransportError::Stalled);
        }
        let mut noise = self.noise.lock().await;
        let mut send = self.send.lock().await;
        if self.dead.load(Ordering::Acquire) {
            return Err(TransportError::Stalled);
        }
        match tokio::time::timeout(limit, write_noise_frame(&mut noise, &mut send, packet)).await {
            Ok(Ok(())) => {
                *self.last_used.lock().await = Instant::now();
                Ok(())
            }
            Ok(Err(e)) => {
                self.dead.store(true, Ordering::Release);
                Err(e)
            }
            Err(_) => {
                self.dead.store(true, Ordering::Release);
                self.conn.close(quinn::VarInt::from_u32(3), b"stalled");
                Err(TransportError::Stalled)
            }
        }
    }
}

struct PendingSend<'a> {
    pending: &'a std::sync::Mutex<HashMap<PoolKey, usize>>,
    key: PoolKey,
}

impl<'a> PendingSend<'a> {
    fn enter(
        pending: &'a std::sync::Mutex<HashMap<PoolKey, usize>>,
        key: PoolKey,
        cap: usize,
    ) -> Option<Self> {
        let mut map = pending.lock().unwrap_or_else(PoisonError::into_inner);
        let n = map.get(&key).copied().unwrap_or(0);
        if n >= cap {
            return None;
        }
        map.insert(key, n + 1);
        Some(Self { pending, key })
    }
}

impl Drop for PendingSend<'_> {
    fn drop(&mut self) {
        let mut map = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = map.get_mut(&self.key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                map.remove(&self.key);
            }
        }
    }
}

#[derive(Default)]
struct Queued {
    total: usize,
    by_source: HashMap<Option<SourceKey>, usize>,
}

struct PacketQueue {
    max_total: usize,
    max_per_source: usize,
    queued: std::sync::Mutex<Queued>,
}

pub struct QueueSlot {
    queue: Arc<PacketQueue>,
    source: Option<SourceKey>,
}

impl PacketQueue {
    fn new(max_total: usize, max_per_source: usize) -> Arc<Self> {
        Arc::new(Self {
            max_total: max_total.max(1),
            max_per_source: max_per_source.max(1),
            queued: std::sync::Mutex::new(Queued::default()),
        })
    }

    fn reserve(self: &Arc<Self>, source: Option<IpAddr>) -> Option<QueueSlot> {
        let source = source.map(SourceKey::of);
        let mut queued = self.queued.lock().unwrap_or_else(PoisonError::into_inner);
        let mine = queued.by_source.get(&source).copied().unwrap_or(0);
        if queued.total >= self.max_total || mine >= self.max_per_source {
            return None;
        }
        queued.total += 1;
        queued.by_source.insert(source, mine + 1);
        Some(QueueSlot {
            queue: Arc::clone(self),
            source,
        })
    }
}

impl Drop for QueueSlot {
    fn drop(&mut self) {
        let mut queued = self
            .queue
            .queued
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        queued.total = queued.total.saturating_sub(1);
        if let Some(n) = queued.by_source.get_mut(&self.source) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                queued.by_source.remove(&self.source);
            }
        }
    }
}

type OpeningGates = std::sync::Mutex<HashMap<PoolKey, Arc<Mutex<Option<Instant>>>>>;

struct OpeningTurn<'a> {
    gates: &'a OpeningGates,
    key: PoolKey,
    gate: Arc<Mutex<Option<Instant>>>,
}

impl<'a> OpeningTurn<'a> {
    fn enter(gates: &'a OpeningGates, key: PoolKey) -> Self {
        let gate = {
            let mut held = gates.lock().unwrap_or_else(PoisonError::into_inner);
            Arc::clone(held.entry(key).or_default())
        };
        Self { gates, key, gate }
    }
}

impl Drop for OpeningTurn<'_> {
    fn drop(&mut self) {
        let mut held = self.gates.lock().unwrap_or_else(PoisonError::into_inner);
        if held
            .get(&self.key)
            .is_some_and(|gate| Arc::ptr_eq(gate, &self.gate) && Arc::strong_count(gate) <= 2)
        {
            held.remove(&self.key);
        }
    }
}

pub struct ConnectionPool {
    endpoint: Endpoint,
    label: Label,
    my_sk: StaticKey,
    pool: Mutex<HashMap<PoolKey, Arc<PooledConnection>>>,
    opening: OpeningGates,
    max_size: usize,
    rendezvous: crate::rendezvous::RendezvousTable,
    send_timeout: Duration,
    connect_timeout: Duration,
    pending: std::sync::Mutex<HashMap<PoolKey, usize>>,
    max_pending_per_peer: usize,
    queue: Arc<PacketQueue>,
    next_hops: Arc<NextHops>,
}

impl ConnectionPool {
    #[must_use]
    pub fn new(endpoint: Endpoint, my_sk: StaticKey) -> Self {
        Self {
            endpoint,
            label: Label::default(),
            my_sk,
            pool: Mutex::new(HashMap::new()),
            opening: std::sync::Mutex::new(HashMap::new()),
            max_size: DEFAULT_MAX_SIZE,
            rendezvous: crate::rendezvous::RendezvousTable::new(),
            send_timeout: DEFAULT_SEND_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            pending: std::sync::Mutex::new(HashMap::new()),
            max_pending_per_peer: DEFAULT_MAX_PENDING_PER_PEER,
            queue: PacketQueue::new(DEFAULT_MAX_QUEUED_PACKETS, DEFAULT_MAX_QUEUED_PER_SOURCE),
            next_hops: Arc::default(),
        }
    }

    #[must_use]
    pub fn with_label(mut self, label: Label) -> Self {
        self.label = label;
        self
    }

    #[must_use]
    pub fn with_next_hops(mut self, next_hops: Arc<NextHops>) -> Self {
        self.next_hops = next_hops;
        self
    }

    #[must_use]
    pub fn next_hops(&self) -> &NextHops {
        &self.next_hops
    }

    #[must_use]
    pub fn rendezvous(&self) -> &crate::rendezvous::RendezvousTable {
        &self.rendezvous
    }

    #[must_use]
    pub fn with_send_timeout(mut self, timeout: Duration) -> Self {
        self.send_timeout = timeout;
        self
    }

    #[must_use]
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    #[must_use]
    pub fn with_max_pending_per_peer(mut self, cap: usize) -> Self {
        self.max_pending_per_peer = cap.max(1);
        self
    }

    #[must_use]
    pub fn with_max_queued_packets(mut self, total: usize, per_source: usize) -> Self {
        self.queue = PacketQueue::new(total, per_source);
        self
    }

    #[must_use]
    pub fn reserve_slot(&self, source: Option<IpAddr>) -> Option<QueueSlot> {
        self.queue.reserve(source)
    }

    #[must_use]
    pub fn with_max_size(mut self, max_size: usize) -> Self {
        self.max_size = max_size.max(1);
        self
    }

    pub async fn len(&self) -> usize {
        self.pool.lock().await.len()
    }

    pub async fn is_empty(&self) -> bool {
        self.pool.lock().await.is_empty()
    }

    pub async fn send(
        &self,
        addr: SocketAddr,
        peer_pk: [u8; 32],
        packet: &[u8],
    ) -> Result<(), TransportError> {
        self.send_from(addr, peer_pk, packet, None).await
    }

    pub(crate) async fn send_from(
        &self,
        addr: SocketAddr,
        peer_pk: [u8; 32],
        packet: &[u8],
        source: Option<std::net::IpAddr>,
    ) -> Result<(), TransportError> {
        let key: PoolKey = (addr, peer_pk);
        let Some(_pending) = PendingSend::enter(&self.pending, key, self.max_pending_per_peer)
        else {
            return Err(TransportError::Busy);
        };

        if self.send_on_cached(&key, packet).await {
            return Ok(());
        }

        let asked = Instant::now();
        let turn = OpeningTurn::enter(&self.opening, key);
        let mut last_failure = turn.gate.lock().await;
        if self.send_on_cached(&key, packet).await {
            return Ok(());
        }
        if last_failure.is_some_and(|failed| failed >= asked) {
            return Err(TransportError::Stalled);
        }
        if self.next_hops.admit_dial(addr, source).is_err() {
            return Err(TransportError::Busy);
        }
        let pooled = match self.open_new(addr, peer_pk).await {
            Ok(pooled) => {
                self.next_hops.handshaken(addr, source);
                pooled
            }
            Err(e) => {
                *last_failure = Some(Instant::now());
                return Err(e);
            }
        };
        pooled.send_packet(packet, self.send_timeout).await?;

        let mut pool = self.pool.lock().await;
        if pool.len() >= self.max_size && !pool.contains_key(&key) {
            self.evict_oldest_locked(&mut pool).await;
        }
        pool.insert(key, pooled);
        Ok(())
    }

    async fn send_on_cached(&self, key: &PoolKey, packet: &[u8]) -> bool {
        let cached = {
            let pool = self.pool.lock().await;
            pool.get(key).cloned()
        };
        let Some(conn) = cached else {
            return false;
        };
        if conn.send_packet(packet, self.send_timeout).await.is_ok() {
            return true;
        }
        self.forget(key, &conn).await;
        debug!("pool: evicted dead connection on send failure");
        false
    }

    async fn forget(&self, key: &PoolKey, conn: &Arc<PooledConnection>) {
        let mut pool = self.pool.lock().await;
        if pool
            .get(key)
            .is_some_and(|current| Arc::ptr_eq(current, conn))
        {
            pool.remove(key);
        }
    }

    async fn evict_oldest_locked(&self, pool: &mut HashMap<PoolKey, Arc<PooledConnection>>) {
        let mut oldest: Option<(PoolKey, Instant)> = None;
        for (k, v) in pool.iter() {
            let ts = *v.last_used.lock().await;
            match oldest {
                None => oldest = Some((*k, ts)),
                Some((_, prev_ts)) if ts < prev_ts => oldest = Some((*k, ts)),
                _ => {}
            }
        }
        if let Some((k, _)) = oldest {
            pool.remove(&k);
            debug!("pool: evicted oldest entry to make room");
        }
    }

    async fn open_new(
        &self,
        addr: SocketAddr,
        peer_pk: [u8; 32],
    ) -> Result<Arc<PooledConnection>, TransportError> {
        tokio::time::timeout(self.connect_timeout, async {
            let conn = connect_relay(&self.endpoint, addr, Service::Mixnet, self.label).await?;
            let (mut send, mut recv) = conn.open_bi().await?;
            let noise = {
                let sk = self.my_sk.get().ok_or(TransportError::KeyWiped)?;
                noise_initiator_handshake(&sk, &peer_pk, &mut send, &mut recv).await?
            };
            Ok(Arc::new(PooledConnection {
                conn,
                send: Mutex::new(send),
                recv,
                noise: Mutex::new(noise),
                last_used: Mutex::new(Instant::now()),
                dead: AtomicBool::new(false),
            }))
        })
        .await
        .map_err(|_| TransportError::Stalled)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypto_gotham::header::{
        derive_route_secrets, flag, mode, wrap_header, RoutingRecord, HEADER_LEN, TRAILER_LEN,
    };
    use rand::{RngCore, SeedableRng};
    use rand_chacha::ChaCha20Rng;
    use std::net::SocketAddrV4;
    use std::sync::Once;
    use tokio::sync::mpsc;
    use x25519_dalek::{PublicKey, StaticSecret};

    use crate::process::Relay;
    use crate::transport::{
        build_client_endpoint, build_server_endpoint, serve_connection, DeliveryHandler,
    };

    static CRYPTO: Once = Once::new();
    fn init() {
        CRYPTO.call_once(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
        });
    }

    fn clamped_sk(rng: &mut ChaCha20Rng) -> [u8; 32] {
        let mut sk = [0u8; 32];
        rng.fill_bytes(&mut sk);
        sk[0] &= 248;
        sk[31] &= 127;
        sk[31] |= 64;
        sk
    }

    async fn spawn_relay(sk: [u8; 32], tx: mpsc::UnboundedSender<Vec<u8>>) -> SocketAddrV4 {
        let handler: DeliveryHandler = Arc::new(move |_hop, payload| {
            let _ = tx.send(payload);
        });
        let server = build_server_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let bound = server.local_addr().unwrap();
        let client = build_client_endpoint().unwrap();
        let relay = Relay::new(sk, 1000, Duration::from_secs(60), 0);
        let relay = Arc::new(Mutex::new(relay));
        let pool = Arc::new(ConnectionPool::new(client, crate::StaticKey::new(&sk)));
        tokio::spawn(async move {
            while let Some(connecting) = server.accept().await {
                let relay = Arc::clone(&relay);
                let pool = Arc::clone(&pool);
                let handler = handler.clone();
                tokio::spawn(async move {
                    if let Ok(conn) = connecting.await {
                        let _ = serve_connection(
                            conn,
                            crate::StaticKey::new(&sk),
                            relay,
                            pool,
                            Some(handler),
                        )
                        .await;
                    }
                });
            }
        });
        match bound {
            SocketAddr::V4(v) => v,
            _ => panic!("v4 expected"),
        }
    }

    fn build_1hop_packet(rng: &mut ChaCha20Rng, relay_sk: [u8; 32], marker: &[u8]) -> Vec<u8> {
        let pks = [PublicKey::from(&StaticSecret::from(relay_sk)).to_bytes()];
        let (alphas, sub_keys) = derive_route_secrets(rng, &pks).unwrap();
        let records = vec![RoutingRecord {
            flag: flag::IS_LAST_HOP,
            ..RoutingRecord::default()
        }];
        let mut trailer = [0u8; TRAILER_LEN];
        rng.fill_bytes(&mut trailer);
        let header =
            wrap_header(rng, mode::BALANCED, &alphas, &sub_keys, &records, trailer).unwrap();
        let mut packet = vec![0u8; crypto_gotham::PACKET_SIZE];
        packet[..HEADER_LEN].copy_from_slice(&header.encode());
        packet[HEADER_LEN..HEADER_LEN + marker.len()].copy_from_slice(marker);
        crypto_gotham::lioness::encrypt(&sub_keys[0].k_payload, &mut packet[HEADER_LEN..]);
        packet
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pool_reuses_connection_for_repeated_sends() {
        init();
        let mut r = ChaCha20Rng::seed_from_u64(0x00C0_FFEE_BABE);
        let sk = clamped_sk(&mut r);
        let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let addr = spawn_relay(sk, tx).await;
        let peer_pk = PublicKey::from(&StaticSecret::from(sk)).to_bytes();

        let endpoint = build_client_endpoint().unwrap();
        let my_sk = clamped_sk(&mut r);
        let pool = ConnectionPool::new(endpoint, crate::StaticKey::new(&my_sk));

        assert!(pool.is_empty().await);

        let p1 = build_1hop_packet(&mut r, sk, b"first-via-pool");
        pool.send(SocketAddr::V4(addr), peer_pk, &p1)
            .await
            .expect("first send");
        assert_eq!(pool.len().await, 1);

        let p2 = build_1hop_packet(&mut r, sk, b"second-via-pool");
        pool.send(SocketAddr::V4(addr), peer_pk, &p2)
            .await
            .expect("second send");
        assert_eq!(pool.len().await, 1, "pool should reuse, not grow");

        let mut got_first = false;
        let mut got_second = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline && !(got_first && got_second) {
            if let Ok(Some(payload)) = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await
            {
                if payload[..b"first-via-pool".len()] == b"first-via-pool"[..] {
                    got_first = true;
                } else if payload[..b"second-via-pool".len()] == b"second-via-pool"[..] {
                    got_second = true;
                }
            }
        }
        assert!(got_first, "first marker never arrived");
        assert!(got_second, "second marker never arrived");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sends_racing_to_a_peer_the_pool_does_not_know_yet_all_arrive_over_one_connection() {
        init();
        let mut r = ChaCha20Rng::seed_from_u64(0x00C0_FFEE_0002);
        let sk = clamped_sk(&mut r);
        let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let addr = spawn_relay(sk, tx).await;
        let peer_pk = PublicKey::from(&StaticSecret::from(sk)).to_bytes();
        let my_sk = clamped_sk(&mut r);
        let pool = Arc::new(ConnectionPool::new(
            build_client_endpoint().unwrap(),
            crate::StaticKey::new(&my_sk),
        ));
        const RACING: u8 = 24;
        let packets: Vec<Vec<u8>> = (0..RACING)
            .map(|n| build_1hop_packet(&mut r, sk, &[b'm', n]))
            .collect();
        let sends: Vec<_> = packets
            .into_iter()
            .map(|packet| {
                let pool = Arc::clone(&pool);
                tokio::spawn(async move { pool.send(SocketAddr::V4(addr), peer_pk, &packet).await })
            })
            .collect();
        for send in sends {
            send.await.unwrap().expect("every send is taken");
        }
        let mut seen = std::collections::HashSet::new();
        while seen.len() < usize::from(RACING) {
            let payload = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "{} of {RACING} packets arrived: a connection the pool opened in a race \
                         and dropped took the packets it carried with it",
                        seen.len()
                    )
                })
                .unwrap();
            assert_eq!(payload[0], b'm');
            seen.insert(payload[1]);
        }
        assert_eq!(pool.len().await, 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sends_racing_to_a_peer_that_never_answers_fail_together_not_one_after_another() {
        init();
        let mut r = ChaCha20Rng::seed_from_u64(0x00C0_FFEE_0003);
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = silent.local_addr().unwrap();
        let my_sk = clamped_sk(&mut r);
        let pool = Arc::new(
            ConnectionPool::new(
                build_client_endpoint().unwrap(),
                crate::StaticKey::new(&my_sk),
            )
            .with_connect_timeout(Duration::from_millis(300)),
        );
        let started = tokio::time::Instant::now();
        let sends: Vec<_> = (0..8)
            .map(|_| {
                let pool = Arc::clone(&pool);
                tokio::spawn(async move { pool.send(addr, [7; 32], &[0; 64]).await })
            })
            .collect();
        for send in sends {
            assert!(send.await.unwrap().is_err());
        }
        assert!(
            started.elapsed() < Duration::from_millis(1500),
            "each waiting send tried the dead peer again in turn: {:?}",
            started.elapsed()
        );
        assert!(pool.is_empty().await);
        drop(silent);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pool_separate_entries_per_peer() {
        init();
        let mut r = ChaCha20Rng::seed_from_u64(0xC0DEC0DE);
        let sk1 = clamped_sk(&mut r);
        let sk2 = clamped_sk(&mut r);
        let (tx1, _rx1) = mpsc::unbounded_channel::<Vec<u8>>();
        let (tx2, _rx2) = mpsc::unbounded_channel::<Vec<u8>>();
        let addr1 = spawn_relay(sk1, tx1).await;
        let addr2 = spawn_relay(sk2, tx2).await;
        let pk1 = PublicKey::from(&StaticSecret::from(sk1)).to_bytes();
        let pk2 = PublicKey::from(&StaticSecret::from(sk2)).to_bytes();

        let endpoint = build_client_endpoint().unwrap();
        let my_sk = clamped_sk(&mut r);
        let pool = ConnectionPool::new(endpoint, crate::StaticKey::new(&my_sk));

        let p1 = build_1hop_packet(&mut r, sk1, b"to-relay-1");
        let p2 = build_1hop_packet(&mut r, sk2, b"to-relay-2");
        pool.send(SocketAddr::V4(addr1), pk1, &p1).await.unwrap();
        pool.send(SocketAddr::V4(addr2), pk2, &p2).await.unwrap();
        assert_eq!(
            pool.len().await,
            2,
            "expected separate pool entries per peer"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pool_enforces_max_size() {
        init();
        let mut r = ChaCha20Rng::seed_from_u64(0xABCD0F0F);
        let sk_a = clamped_sk(&mut r);
        let sk_b = clamped_sk(&mut r);
        let sk_c = clamped_sk(&mut r);
        let (tx_a, _) = mpsc::unbounded_channel::<Vec<u8>>();
        let (tx_b, _) = mpsc::unbounded_channel::<Vec<u8>>();
        let (tx_c, _) = mpsc::unbounded_channel::<Vec<u8>>();
        let addr_a = spawn_relay(sk_a, tx_a).await;
        let addr_b = spawn_relay(sk_b, tx_b).await;
        let addr_c = spawn_relay(sk_c, tx_c).await;
        let pk_a = PublicKey::from(&StaticSecret::from(sk_a)).to_bytes();
        let pk_b = PublicKey::from(&StaticSecret::from(sk_b)).to_bytes();
        let pk_c = PublicKey::from(&StaticSecret::from(sk_c)).to_bytes();

        let endpoint = build_client_endpoint().unwrap();
        let my_sk = clamped_sk(&mut r);
        let pool = ConnectionPool::new(endpoint, crate::StaticKey::new(&my_sk)).with_max_size(2);

        let pa = build_1hop_packet(&mut r, sk_a, b"a");
        let pb = build_1hop_packet(&mut r, sk_b, b"b");
        let pc = build_1hop_packet(&mut r, sk_c, b"c");

        pool.send(SocketAddr::V4(addr_a), pk_a, &pa).await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        pool.send(SocketAddr::V4(addr_b), pk_b, &pb).await.unwrap();
        assert_eq!(pool.len().await, 2);
        tokio::time::sleep(Duration::from_millis(10)).await;
        pool.send(SocketAddr::V4(addr_c), pk_c, &pc).await.unwrap();
        assert_eq!(pool.len().await, 2, "max size must be enforced");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_next_hop_that_never_reads_does_not_wedge_the_pool() {
        init();
        let mut r = ChaCha20Rng::seed_from_u64(0x5110_E417);
        let sk = clamped_sk(&mut r);
        let mut shut = quinn::TransportConfig::default();
        shut.stream_receive_window(quinn::VarInt::from_u32(1024));
        let addr = crate::transport::tests::spawn_silent_peer(sk, Some(shut)).await;
        let pk = PublicKey::from(&StaticSecret::from(sk)).to_bytes();
        let packet = vec![0u8; crypto_gotham::PACKET_SIZE];

        let quick = ConnectionPool::new(
            build_client_endpoint().unwrap(),
            crate::StaticKey::new(&clamped_sk(&mut r)),
        )
        .with_send_timeout(Duration::from_millis(300));
        let first =
            tokio::time::timeout(Duration::from_secs(10), quick.send(addr, pk, &packet)).await;
        assert!(
            matches!(first, Ok(Err(_))),
            "a send to a hop whose window never opens must fail, not wait forever"
        );

        let capped = Arc::new(
            ConnectionPool::new(
                build_client_endpoint().unwrap(),
                crate::StaticKey::new(&clamped_sk(&mut r)),
            )
            .with_send_timeout(Duration::from_secs(2))
            .with_max_pending_per_peer(4),
        );
        let started = std::time::Instant::now();
        let queued: Vec<_> = (0..16)
            .map(|_| {
                let pool = Arc::clone(&capped);
                let packet = packet.clone();
                tokio::spawn(async move { pool.send(addr, pk, &packet).await })
            })
            .collect();
        let mut busy = 0;
        for task in queued {
            let outcome = tokio::time::timeout(Duration::from_secs(10), task)
                .await
                .expect("every queued send returns")
                .expect("send task");
            assert!(outcome.is_err(), "nothing reaches a hop that never reads");
            if matches!(outcome, Err(TransportError::Busy)) {
                busy += 1;
            }
        }
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the sends queued behind a wedged hop give up too"
        );
        assert_eq!(
            busy, 12,
            "past the per-peer cap a send is refused at once instead of queueing"
        );
    }

    #[tokio::test]
    async fn one_source_cannot_fill_the_queue_of_delayed_packets() {
        init();
        let pool = ConnectionPool::new(
            build_client_endpoint().unwrap(),
            crate::StaticKey::new(&[7u8; 32]),
        )
        .with_max_queued_packets(6, 4);
        let flooder: std::net::IpAddr = "203.0.113.9".parse().unwrap();
        let other: std::net::IpAddr = "198.51.100.4".parse().unwrap();
        let held: Vec<_> = (0..4)
            .map(|_| pool.reserve_slot(Some(flooder)).expect("within its share"))
            .collect();
        assert!(
            pool.reserve_slot(Some(flooder)).is_none(),
            "a source past its share waits for none of the others' room"
        );
        let _a = pool
            .reserve_slot(Some(other))
            .expect("another source still gets room");
        let _b = pool
            .reserve_slot(None)
            .expect("and so does traffic of no known source");
        assert!(
            pool.reserve_slot(Some(other)).is_none(),
            "the total is bounded too"
        );
        drop(held);
        assert!(
            pool.reserve_slot(Some(flooder)).is_some(),
            "slots come back"
        );
    }
}
