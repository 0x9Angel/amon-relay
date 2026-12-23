// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
// Copyright (C) 2026 0x9Angel.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use crypto_gotham::source::SourceKey;
use quinn::Connection;
use snow::TransportState;
use tokio::sync::{mpsc, Mutex};
use tracing::{debug, info, warn};

use crate::limits::Timeouts;
use crate::static_key::StaticKey;
use crate::transport::{
    build_rendezvous_client_endpoint, connect_relay, noise_ik_initiator_handshake,
    noise_ik_responder_handshake, read_noise_frame, write_noise_frame, Label, Service,
    TransportError,
};

pub const PUSH_TIMEOUT: Duration = Duration::from_secs(5);

pub struct RendezvousTunnel {
    pub peer_pk: [u8; 32],
    src_ip: std::net::IpAddr,
    conn: Connection,
    send: Mutex<quinn::SendStream>,
    noise: Mutex<TransportState>,
    push_timeout: Duration,
}

impl RendezvousTunnel {
    pub async fn push(&self, packet: &[u8]) -> Result<(), TransportError> {
        let mut send = self.send.lock().await;
        let mut noise = self.noise.lock().await;
        match tokio::time::timeout(
            self.push_timeout,
            write_noise_frame(&mut noise, &mut send, packet),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => {
                self.conn
                    .close(quinn::VarInt::from_u32(3), b"rendezvous tunnel stalled");
                Err(TransportError::Stalled)
            }
        }
    }
}

pub const MAX_TUNNELS: usize = 512;

const MAX_TUNNELS_PER_SOURCE: usize = 8;

const MAX_TUNNELS_PER_SITE: usize = 16;

fn may_admit(held: impl ExactSizeIterator<Item = IpAddr>, ip: IpAddr, is_refresh: bool) -> bool {
    if is_refresh {
        return true;
    }
    if held.len() >= MAX_TUNNELS {
        return false;
    }
    let source = SourceKey::of(ip);
    let site = source.site();
    let (mut from_source, mut from_site) = (0, 0);
    for other in held.map(SourceKey::of) {
        from_source += usize::from(other == source);
        from_site += usize::from(site.is_some() && other.site() == site);
    }
    from_source < MAX_TUNNELS_PER_SOURCE && from_site < MAX_TUNNELS_PER_SITE
}

#[derive(Clone)]
pub struct RendezvousTable {
    inner: Arc<Mutex<HashMap<[u8; 32], Arc<RendezvousTunnel>>>>,
    push_timeout: Duration,
}

impl Default for RendezvousTable {
    fn default() -> Self {
        Self {
            inner: Arc::default(),
            push_timeout: PUSH_TIMEOUT,
        }
    }
}

impl RendezvousTable {
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_push_timeout(mut self, timeout: Duration) -> Self {
        self.push_timeout = timeout;
        self
    }

    async fn register(&self, tunnel: Arc<RendezvousTunnel>) -> bool {
        let mut m = self.inner.lock().await;
        let is_refresh = m.contains_key(&tunnel.peer_pk);
        if !may_admit(m.values().map(|t| t.src_ip), tunnel.src_ip, is_refresh) {
            return false;
        }
        m.insert(tunnel.peer_pk, tunnel);
        true
    }

    async fn remove_if_current(&self, tunnel: &Arc<RendezvousTunnel>) {
        let mut m = self.inner.lock().await;
        if let Some(cur) = m.get(&tunnel.peer_pk) {
            if !Arc::ptr_eq(cur, tunnel) {
                return;
            }
        }
        m.remove(&tunnel.peer_pk);
    }

    pub async fn get(&self, peer_pk: &[u8; 32]) -> Option<Arc<RendezvousTunnel>> {
        self.inner.lock().await.get(peer_pk).cloned()
    }

    pub async fn push(&self, peer_pk: &[u8; 32], packet: &[u8]) -> Result<bool, TransportError> {
        let Some(tunnel) = self.get(peer_pk).await else {
            return Ok(false);
        };
        tunnel.push(packet).await?;
        Ok(true)
    }

    pub async fn len(&self) -> usize {
        self.inner.lock().await.len()
    }

    pub async fn is_empty(&self) -> bool {
        self.len().await == 0
    }
}

pub async fn serve_rendezvous_connection(
    conn: Connection,
    static_sk: StaticKey,
    table: RendezvousTable,
) -> Result<(), TransportError> {
    serve_rendezvous_connection_within(conn, static_sk, table, Timeouts::default()).await
}

pub async fn serve_rendezvous_connection_within(
    conn: Connection,
    static_sk: StaticKey,
    table: RendezvousTable,
    timeouts: Timeouts,
) -> Result<(), TransportError> {
    let src_ip = conn.remote_address().ip();
    let (send, recv, noise, peer_pk) = tokio::time::timeout(timeouts.handshake, async {
        let (mut send, mut recv) = conn.accept_bi().await?;
        let (noise, peer_pk) = {
            let sk = static_sk.get().ok_or(TransportError::KeyWiped)?;
            noise_ik_responder_handshake(&sk, &mut send, &mut recv).await?
        };
        Ok::<_, TransportError>((send, recv, noise, peer_pk))
    })
    .await
    .map_err(|_| TransportError::Stalled)??;
    info!("rendezvous tunnel established");
    debug!(peer = %hex::encode(peer_pk), "rendezvous tunnel peer");

    let tunnel = Arc::new(RendezvousTunnel {
        peer_pk,
        src_ip,
        conn: conn.clone(),
        send: Mutex::new(send),
        noise: Mutex::new(noise),
        push_timeout: table.push_timeout,
    });
    if !table.register(Arc::clone(&tunnel)).await {
        warn!("rendezvous table full — rejecting tunnel");
        debug!(peer = %hex::encode(peer_pk), "rendezvous tunnel refused");
        conn.close(1u32.into(), b"rendezvous full");
        return Ok(());
    }

    let reason = conn.closed().await;
    let _ = &recv;
    debug!(peer = %hex::encode(peer_pk), ?reason, "rendezvous tunnel closed");
    table.remove_if_current(&tunnel).await;
    Ok(())
}

pub async fn run_rendezvous_client(
    r_addr: SocketAddr,
    r_pk: [u8; 32],
    my_sk: StaticKey,
    inbound_tx: mpsc::Sender<Vec<u8>>,
) {
    run_rendezvous_client_as(r_addr, r_pk, my_sk, inbound_tx, Label::Former).await;
}

pub async fn run_rendezvous_client_as(
    r_addr: SocketAddr,
    r_pk: [u8; 32],
    my_sk: StaticKey,
    inbound_tx: mpsc::Sender<Vec<u8>>,
    label: Label,
) {
    const RETRY: Duration = Duration::from_secs(3);
    loop {
        if inbound_tx.is_closed() || my_sk.is_wiped() {
            return;
        }
        match rendezvous_session(r_addr, &r_pk, &my_sk, &inbound_tx, label).await {
            Ok(()) => debug!("rendezvous session ended; reconnecting"),
            Err(TransportError::KeyWiped) => return,
            Err(e) => warn!(error = %e.kind(), "rendezvous session failed; retrying"),
        }
        if inbound_tx.is_closed() || my_sk.is_wiped() {
            return;
        }
        tokio::time::sleep(RETRY).await;
    }
}

async fn rendezvous_session(
    r_addr: SocketAddr,
    r_pk: &[u8; 32],
    my_sk: &StaticKey,
    inbound_tx: &mpsc::Sender<Vec<u8>>,
    label: Label,
) -> Result<(), TransportError> {
    let endpoint = build_rendezvous_client_endpoint()?;
    let conn = connect_relay(&endpoint, r_addr, Service::Rendezvous, label).await?;
    let (mut send, mut recv) = conn.open_bi().await?;
    let mut noise = {
        let sk = my_sk.get().ok_or(TransportError::KeyWiped)?;
        noise_ik_initiator_handshake(&sk, r_pk, &mut send, &mut recv).await?
    };
    info!("rendezvous tunnel up — inbound now arrives via R");

    let _keep_send = send;
    loop {
        let packet = read_noise_frame(&mut noise, &mut recv).await?;
        if inbound_tx.send(packet).await.is_err() {
            return Ok(());
        }
    }
}

pub const RENDEZVOUS_INBOUND_QUEUE: usize = 256;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::build_server_endpoint;
    use crypto_gotham::PACKET_SIZE;
    use x25519_dalek::{PublicKey, StaticSecret};

    fn keypair(seed: u8) -> ([u8; 32], [u8; 32]) {
        let sk = [seed; 32];
        let pk = PublicKey::from(&StaticSecret::from(sk)).to_bytes();
        (sk, pk)
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn admits(held: &[IpAddr], newcomer: &str, is_refresh: bool) -> bool {
        super::may_admit(held.iter().copied(), ip(newcomer), is_refresh)
    }

    fn many(count: usize, address: impl Fn(usize) -> String) -> Vec<IpAddr> {
        (0..count).map(|i| ip(&address(i))).collect()
    }

    #[test]
    fn may_admit_bounds_global_and_per_ip() {
        assert!(admits(&[], "203.0.113.9", false), "empty table admits");
        let full = many(MAX_TUNNELS, |i| format!("10.{}.{}.1", i / 256, i % 256));
        assert!(
            !admits(&full, "203.0.113.9", false),
            "global-full rejects new"
        );
        assert!(
            admits(&full, "203.0.113.9", true),
            "refresh exempt from global cap"
        );
        let one = vec![ip("203.0.113.9"); MAX_TUNNELS_PER_SOURCE];
        assert!(
            !admits(&one, "203.0.113.9", false),
            "per-IP-full rejects a new identity from that IP"
        );
        assert!(
            !admits(&one, "::ffff:203.0.113.9", false),
            "the mapped form of that address is that address"
        );
        assert!(
            admits(&one[1..], "203.0.113.9", false),
            "under the per-IP cap still admits"
        );
        assert!(
            admits(&one, "203.0.113.10", false),
            "another IPv4 address is another source"
        );
        assert!(
            admits(&one, "203.0.113.9", true),
            "refresh exempt from per-IP cap"
        );
    }

    #[test]
    fn may_admit_counts_an_ipv6_network_not_each_of_its_addresses() {
        let network = many(MAX_TUNNELS_PER_SOURCE, |i| format!("2001:db8:1:1::{i:x}"));
        assert!(
            !admits(&network, "2001:db8:1:1::ffff", false),
            "a fresh address in a full /64 is the same source"
        );
        assert!(admits(&network, "2001:db8:1:2::1", false));
        let site = many(MAX_TUNNELS_PER_SITE, |i| {
            format!("2001:db8:1:{:x}::1", i / MAX_TUNNELS_PER_SOURCE)
        });
        assert!(
            !admits(&site, "2001:db8:1:ff::1", false),
            "a fresh /64 of a full /48 is refused"
        );
        assert!(admits(&site[1..], "2001:db8:1:ff::1", false));
        assert!(
            admits(&site, "2001:db8:2::1", false),
            "another /48 is admitted"
        );
        assert!(admits(&site, "2001:db8:1:ff::1", true));
    }

    #[tokio::test]
    async fn rendezvous_tunnel_delivers_pushed_packet_to_cgnat_relay() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (r_sk, r_pk) = keypair(0x11);
        let (n_sk, n_pk) = keypair(0x22);

        let server = build_server_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let r_addr = server.local_addr().unwrap();
        let table = RendezvousTable::new();
        {
            let table = table.clone();
            tokio::spawn(async move {
                if let Some(inc) = server.accept().await {
                    if let Ok(conn) = inc.await {
                        let _ =
                            serve_rendezvous_connection(conn, crate::StaticKey::new(&r_sk), table)
                                .await;
                    }
                }
            });
        }

        let (tx, mut rx) = mpsc::channel(64);
        tokio::spawn(run_rendezvous_client(
            r_addr,
            r_pk,
            crate::StaticKey::new(&n_sk),
            tx,
        ));

        let mut tries = 0;
        while table.get(&n_pk).await.is_none() {
            tries += 1;
            assert!(tries < 100, "tunnel never registered");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let mut packet = vec![0u8; PACKET_SIZE];
        packet[0] = 0xAB;
        packet[PACKET_SIZE - 1] = 0xCD;
        assert!(
            table.push(&n_pk, &packet).await.unwrap(),
            "N should be hosted"
        );

        let got = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("push should arrive")
            .expect("channel open");
        assert_eq!(got, packet, "N must receive the exact packet R pushed");

        let (_, stranger_pk) = keypair(0x99);
        assert!(!table.push(&stranger_pk, &packet).await.unwrap());
    }

    #[tokio::test]
    async fn a_wiped_key_ends_the_rendezvous_client_instead_of_reconnecting() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (r_sk, r_pk) = keypair(0x13);
        let (n_sk, n_pk) = keypair(0x24);

        let server = build_server_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let r_addr = server.local_addr().unwrap();
        let table = RendezvousTable::new();
        {
            let server = server.clone();
            let table = table.clone();
            tokio::spawn(async move {
                while let Some(inc) = server.accept().await {
                    let table = table.clone();
                    tokio::spawn(async move {
                        if let Ok(conn) = inc.await {
                            let _ = serve_rendezvous_connection(
                                conn,
                                crate::StaticKey::new(&r_sk),
                                table,
                            )
                            .await;
                        }
                    });
                }
            });
        }

        let key = crate::StaticKey::new(&n_sk);
        let (tx, _rx) = mpsc::channel(64);
        let client = tokio::spawn(run_rendezvous_client(r_addr, r_pk, key.clone(), tx));
        let mut tries = 0;
        while table.get(&n_pk).await.is_none() {
            tries += 1;
            assert!(tries < 100, "tunnel never registered");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        key.wipe();
        server.close(0u32.into(), b"");

        tokio::time::timeout(Duration::from_secs(10), client)
            .await
            .expect("the client keeps reconnecting with a key it should no longer have")
            .unwrap();
    }

    #[tokio::test]
    async fn end_to_end_packet_reaches_cgnat_relay_via_rendezvous() {
        use crate::process::{ProcessOutcome, Relay};
        use crypto_gotham::header::{
            derive_route_secrets, flag, mode, wrap_header, RoutingRecord, HEADER_LEN, TRAILER_LEN,
        };
        use rand::{RngCore, SeedableRng};
        use rand_chacha::ChaCha20Rng;

        let _ = rustls::crypto::ring::default_provider().install_default();
        let r_sk = [0x31u8; 32];
        let n_sk = [0x32u8; 32];
        let r_pk = PublicKey::from(&StaticSecret::from(r_sk)).to_bytes();
        let n_pk = PublicKey::from(&StaticSecret::from(n_sk)).to_bytes();

        let mut rng = ChaCha20Rng::seed_from_u64(0xB3B3_B3B3);
        let (alphas, sub_keys) = derive_route_secrets(&mut rng, &[r_pk, n_pk]).unwrap();
        let records = vec![
            RoutingRecord {
                next_ipv4: [0, 0, 0, 0],
                next_port: 0,
                next_node_id: n_pk,
                next_gamma: [0; 16],
                delay_micros: 0,
                flag: flag::VIA_RENDEZVOUS,
                _padding: [0; 5],
            },
            RoutingRecord {
                next_ipv4: [0, 0, 0, 0],
                next_port: 0,
                next_node_id: [0xEE; 32],
                next_gamma: [0; 16],
                delay_micros: 0,
                flag: flag::IS_LAST_HOP,
                _padding: [0; 5],
            },
        ];
        let mut trailer = [0u8; TRAILER_LEN];
        rng.fill_bytes(&mut trailer);
        let header = wrap_header(
            &mut rng,
            mode::BALANCED,
            &alphas,
            &sub_keys,
            &records,
            trailer,
        )
        .unwrap();
        let mut packet = vec![0u8; PACKET_SIZE];
        packet[..HEADER_LEN].copy_from_slice(&header.encode());
        for (i, b) in packet[HEADER_LEN..].iter_mut().enumerate() {
            *b = (i % 256) as u8;
        }
        let expected: Vec<u8> = (0..PACKET_SIZE - HEADER_LEN)
            .map(|i| (i % 256) as u8)
            .collect();
        for sub in sub_keys.iter().rev() {
            crypto_gotham::lioness::encrypt(&sub.k_payload, &mut packet[HEADER_LEN..]);
        }

        let server = build_server_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let r_addr = server.local_addr().unwrap();
        let table = RendezvousTable::new();
        {
            let table = table.clone();
            tokio::spawn(async move {
                if let Some(inc) = server.accept().await {
                    if let Ok(conn) = inc.await {
                        let _ =
                            serve_rendezvous_connection(conn, crate::StaticKey::new(&r_sk), table)
                                .await;
                    }
                }
            });
        }
        let (tx, mut rx) = mpsc::channel(64);
        tokio::spawn(run_rendezvous_client(
            r_addr,
            r_pk,
            crate::StaticKey::new(&n_sk),
            tx,
        ));
        let mut tries = 0;
        while table.get(&n_pk).await.is_none() {
            tries += 1;
            assert!(tries < 100, "tunnel never registered");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let mut r_relay = Relay::new(r_sk, 100_000, Duration::from_secs(60), 0);
        let inner = match r_relay.process(&mut rng, &packet) {
            ProcessOutcome::Forward {
                via_rendezvous,
                next_node_id,
                packet,
                ..
            } => {
                assert!(via_rendezvous, "R must forward via rendezvous");
                assert_eq!(next_node_id, n_pk);
                packet
            }
            _ => panic!("R should Forward"),
        };

        assert!(table.push(&n_pk, &inner).await.unwrap(), "N must be hosted");

        let received = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("N should receive the pushed packet")
            .expect("channel open");
        let mut n_relay = Relay::new(n_sk, 100_000, Duration::from_secs(60), 0);
        match n_relay.process(&mut rng, &received) {
            ProcessOutcome::DeliverLocal { payload, .. } => {
                assert_eq!(
                    payload.into_vec(),
                    expected,
                    "N must recover the original payload"
                );
            }
            _ => panic!("N (last hop) should DeliverLocal"),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_tunnel_that_never_reads_is_dropped_instead_of_wedging_r() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (r_sk, r_pk) = keypair(0x51);
        let (n_sk, n_pk) = keypair(0x52);

        let server = build_server_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let r_addr = server.local_addr().unwrap();
        let table = RendezvousTable::new().with_push_timeout(Duration::from_millis(300));
        {
            let table = table.clone();
            tokio::spawn(async move {
                if let Some(inc) = server.accept().await {
                    if let Ok(conn) = inc.await {
                        let _ =
                            serve_rendezvous_connection(conn, crate::StaticKey::new(&r_sk), table)
                                .await;
                    }
                }
            });
        }

        let mut transport = quinn::TransportConfig::default();
        transport.stream_receive_window(quinn::VarInt::from_u32(4096));
        transport.receive_window(quinn::VarInt::from_u32(8192));
        transport.keep_alive_interval(Some(Duration::from_millis(200)));
        let endpoint =
            crate::transport::tests::chatty_client(crate::transport::RENDEZVOUS_ALPN, transport);
        let conn = endpoint
            .connect(r_addr, "gotham-relay.local")
            .unwrap()
            .await
            .unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let _noise = noise_ik_initiator_handshake(&n_sk, &r_pk, &mut send, &mut recv)
            .await
            .unwrap();

        let mut tries = 0;
        while table.get(&n_pk).await.is_none() {
            tries += 1;
            assert!(tries < 100, "tunnel never registered");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let packet = vec![0u8; PACKET_SIZE];
        let failed = tokio::time::timeout(Duration::from_secs(10), async {
            for _ in 0..64 {
                if table.push(&n_pk, &packet).await.is_err() {
                    return true;
                }
            }
            false
        })
        .await;
        assert_eq!(
            failed.ok(),
            Some(true),
            "pushing into a tunnel that never reads must fail, not hold every forward"
        );
        let mut gone = false;
        for _ in 0..100 {
            if table.get(&n_pk).await.is_none() {
                gone = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(gone, "and the wedged tunnel leaves the table");
    }
}
