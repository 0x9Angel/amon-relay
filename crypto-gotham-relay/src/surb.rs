// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
// Copyright (C) 2026 0x9Angel.

use std::net::{Ipv4Addr, SocketAddrV4};

use crypto_gotham::directory::SelectedPath;
use crypto_gotham::header::{
    derive_route_secrets, flag, mode, wrap_header, RoutingRecord, HEADER_LEN, MAX_HOPS, TRAILER_LEN,
};
use crypto_gotham::{lioness, PACKET_SIZE};
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::ZeroizeOnDrop;

use crate::client::MAX_PAYLOAD_SIZE;
use crate::transport::{forward_packet, TransportError};

#[derive(Debug, thiserror::Error)]
pub enum SurbError {
    #[error("surb hop_count must be in 2..={MAX_HOPS}")]
    BadHopCount,
    #[error("surb directory field malformed")]
    BadDirectory,
    #[error("surb header build failed")]
    Header,
    #[error("surb reply exceeds one packet")]
    ReplyTooLarge,
    #[error("surb reply framing invalid")]
    BadReply,
    #[error("surb transport: {0}")]
    Transport(#[from] TransportError),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Surb {
    header: Vec<u8>,
    first_hop_ipv4: [u8; 4],
    first_hop_port: u16,
    first_hop_node_id: [u8; 32],
    reply_key: [u8; 32],
    #[serde(default, rename = "t", skip_serializing_if = "Option::is_none")]
    issued_minute: Option<u64>,
}

#[derive(Clone, ZeroizeOnDrop)]
pub struct SurbKeys {
    payload_keys: Vec<[u8; 32]>,
    reply_key: [u8; 32],
}

fn reply_hop_delay_micros<R: RngCore + ?Sized>(
    mode: crypto_gotham::cover::CoverMode,
    rng: &mut R,
) -> u32 {
    let sched = crate::delay::PoissonScheduler::new(mode.mean_hop_delay_micros());
    let micros = sched.next_delay(rng).as_micros().min(u32::MAX as u128) as u32;
    micros.max(1)
}

pub fn build_surb<R: CryptoRng + RngCore>(
    rng: &mut R,
    path: &SelectedPath<'_>,
) -> Result<(Surb, SurbKeys), SurbError> {
    build_surb_with_delay(rng, path, crypto_gotham::cover::CoverMode::Balanced)
}

pub fn build_surb_with_delay<R: CryptoRng + RngCore>(
    rng: &mut R,
    path: &SelectedPath<'_>,
    mode: crypto_gotham::cover::CoverMode,
) -> Result<(Surb, SurbKeys), SurbError> {
    let n = path.hops.len();
    if !(2..=MAX_HOPS).contains(&n) {
        return Err(SurbError::BadHopCount);
    }

    let recipient_pks: Vec<[u8; 32]> = path
        .hops
        .iter()
        .map(|r| r.kem_pubkey_bytes())
        .collect::<crypto_gotham::Result<Vec<_>>>()
        .map_err(|_| SurbError::BadDirectory)?;
    let (alphas, sub_keys) =
        derive_route_secrets(rng, &recipient_pks).map_err(|_| SurbError::Header)?;

    let mut records: Vec<RoutingRecord> = Vec::with_capacity(n);
    for i in 0..n {
        let mut rec = RoutingRecord::default();
        if i + 1 < n {
            let next = path.hops[i + 1];
            rec.next_node_id = next
                .kem_pubkey_bytes()
                .map_err(|_| SurbError::BadDirectory)?;
            if next.rendezvous.is_some() {
                rec.flag = flag::VIA_RENDEZVOUS;
            } else {
                rec.next_ipv4 = next.ipv4_octets().map_err(|_| SurbError::BadDirectory)?;
                rec.next_port = next.port().map_err(|_| SurbError::BadDirectory)?;
            }
        } else {
            rec.flag = flag::IS_LAST_HOP;
        }
        rec.delay_micros = reply_hop_delay_micros(mode, rng);
        records.push(rec);
    }

    let mut trailer = [0u8; TRAILER_LEN];
    rng.fill_bytes(&mut trailer);
    let header = wrap_header(rng, mode::BALANCED, &alphas, &sub_keys, &records, trailer)
        .map_err(|_| SurbError::Header)?;

    let mut reply_key = [0u8; 32];
    rng.fill_bytes(&mut reply_key);

    let first = path.hops[0];
    if first.rendezvous.is_some() {
        return Err(SurbError::BadDirectory);
    }
    let surb = Surb {
        header: header.encode().to_vec(),
        first_hop_ipv4: first.ipv4_octets().map_err(|_| SurbError::BadDirectory)?,
        first_hop_port: first.port().map_err(|_| SurbError::BadDirectory)?,
        first_hop_node_id: first
            .kem_pubkey_bytes()
            .map_err(|_| SurbError::BadDirectory)?,
        reply_key,
        issued_minute: None,
    };
    let keys = SurbKeys {
        payload_keys: sub_keys.iter().map(|s| s.k_payload).collect(),
        reply_key,
    };
    Ok((surb, keys))
}

impl Surb {
    pub fn to_bytes(&self) -> Option<Vec<u8>> {
        rmp_serde::to_vec_named(self).ok()
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        rmp_serde::from_slice(b).ok()
    }

    #[must_use]
    pub fn stamped(mut self, issued_minute: u64) -> Self {
        self.issued_minute = Some(issued_minute);
        self
    }

    #[must_use]
    pub fn issued_minute(&self) -> Option<u64> {
        self.issued_minute
    }

    #[must_use]
    pub fn can_carry_a_reply(&self) -> bool {
        let ip = Ipv4Addr::from(self.first_hop_ipv4);
        self.header.len() == HEADER_LEN
            && self.first_hop_port != 0
            && !ip.is_unspecified()
            && !ip.is_broadcast()
            && !ip.is_multicast()
    }

    pub fn first_hop(&self) -> (SocketAddrV4, [u8; 32]) {
        (
            SocketAddrV4::new(Ipv4Addr::from(self.first_hop_ipv4), self.first_hop_port),
            self.first_hop_node_id,
        )
    }

    pub fn seal_reply(&self, reply: &[u8]) -> Result<Vec<u8>, SurbError> {
        if self.header.len() != HEADER_LEN {
            return Err(SurbError::Header);
        }
        if reply.len() + 4 > MAX_PAYLOAD_SIZE {
            return Err(SurbError::ReplyTooLarge);
        }
        let mut region = vec![0u8; PACKET_SIZE - HEADER_LEN];
        region[0..4].copy_from_slice(&(reply.len() as u32).to_be_bytes());
        region[4..4 + reply.len()].copy_from_slice(reply);
        lioness::encrypt(&self.reply_key, &mut region);

        let mut packet = vec![0u8; PACKET_SIZE];
        packet[..HEADER_LEN].copy_from_slice(&self.header);
        packet[HEADER_LEN..].copy_from_slice(&region);
        Ok(packet)
    }
}

impl SurbKeys {
    pub fn open(&self, delivered_region: &[u8]) -> Option<Vec<u8>> {
        if delivered_region.len() < PACKET_SIZE - HEADER_LEN {
            return None;
        }
        let mut buf = delivered_region.to_vec();
        for k in self.payload_keys.iter().rev() {
            lioness::encrypt(k, &mut buf);
        }
        lioness::decrypt(&self.reply_key, &mut buf);

        let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        if 4 + len > buf.len() {
            return None;
        }
        Some(buf[4..4 + len].to_vec())
    }
}

pub async fn ship_surb_reply(
    endpoint: &quinn::Endpoint,
    my_sk: &[u8; 32],
    surb: &Surb,
    reply: &[u8],
) -> Result<(), SurbError> {
    let packet = surb.seal_reply(reply)?;
    let (addr, first_node) = surb.first_hop();
    forward_packet(
        endpoint,
        std::net::SocketAddr::V4(addr),
        &first_node,
        my_sk,
        &packet,
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypto_gotham::directory::{RelayDescriptor, RelayTier};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};

    const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    use std::sync::{Arc, Once};
    use std::time::Duration;
    use tokio::sync::{mpsc, Mutex};
    use x25519_dalek::{PublicKey, StaticSecret};

    use crate::pool::ConnectionPool;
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

    fn descriptor_from(sk: [u8; 32], addr: SocketAddrV4, tier: RelayTier) -> RelayDescriptor {
        let pk = PublicKey::from(&StaticSecret::from(sk)).to_bytes();
        RelayDescriptor {
            id_pubkey_hex: hex::encode(pk),
            kem_pubkey_hex: hex::encode(pk),
            addr: addr.to_string(),
            tier,
            country: Some("FR".into()),
            asn: None,
            operator: Some(hex::encode(&pk[..4])),
            uptime_pct: Some(99.9),
            mailbox: false,
            rendezvous: None,
            rendezvous_capable: false,
        }
    }

    async fn spawn_relay(sk: [u8; 32], delivery: Option<DeliveryHandler>) -> SocketAddrV4 {
        let server = build_server_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let bound = server.local_addr().unwrap();
        let client = build_client_endpoint().unwrap();
        let relay = Arc::new(Mutex::new(Relay::new(sk, 4096, Duration::from_secs(60), 0)));
        let pool = Arc::new(ConnectionPool::new(client, crate::StaticKey::new(&sk)));
        tokio::spawn(async move {
            while let Some(connecting) = server.accept().await {
                let relay = Arc::clone(&relay);
                let pool = Arc::clone(&pool);
                let delivery = delivery.clone();
                tokio::spawn(async move {
                    if let Ok(conn) = connecting.await {
                        let _ = serve_connection(
                            conn,
                            crate::StaticKey::new(&sk),
                            relay,
                            pool,
                            delivery,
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

    #[test]
    fn a_reply_hop_delay_is_drawn_from_the_same_law_as_a_forward_one() {
        use crypto_gotham::cover::CoverMode;
        let mut r = ChaCha20Rng::seed_from_u64(0xDE1A_1234);

        for mode in [
            CoverMode::LowLatency,
            CoverMode::Balanced,
            CoverMode::Paranoid,
        ] {
            let n = 4000;
            let samples: Vec<u32> = (0..n)
                .map(|_| reply_hop_delay_micros(mode, &mut r))
                .collect();

            assert!(
                samples.iter().all(|d| *d != 0),
                "{mode:?}: a reply carried the reserved 0, which is a free \
                 forward/reply distinguisher",
            );

            let mean = samples.iter().map(|d| *d as f64).sum::<f64>() / n as f64;
            let expected = mode.mean_hop_delay_micros() as f64;
            assert!(
                (mean - expected).abs() < expected * 0.15,
                "{mode:?}: mean {mean:.0} µs is not the forward law's {expected:.0} µs",
            );

            let distinct = samples
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len();
            assert!(distinct > n / 2, "{mode:?}: delays are not actually random");
        }
    }

    #[test]
    fn a_built_surb_carries_no_sentinel_delay() {
        use crypto_gotham::cover::CoverMode;
        let mut r = ChaCha20Rng::seed_from_u64(0x50FA_50FA);
        for mode in [CoverMode::LowLatency, CoverMode::Paranoid] {
            for _ in 0..64 {
                assert!(reply_hop_delay_micros(mode, &mut r) >= 1);
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn surb_reply_reaches_creator_through_mixnet() {
        init();
        let mut r = ChaCha20Rng::seed_from_u64(0x050D_B0DB_0DB0);

        let sk_entry = clamped_sk(&mut r);
        let sk_mix = clamped_sk(&mut r);
        let sk_self = clamped_sk(&mut r);

        let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let capture: DeliveryHandler = Arc::new(move |_hop, payload: Vec<u8>| {
            let _ = tx.send(payload);
        });

        let addr_entry = spawn_relay(sk_entry, None).await;
        let addr_mix = spawn_relay(sk_mix, None).await;
        let addr_self = spawn_relay(sk_self, Some(capture)).await;

        let hops = [
            descriptor_from(sk_entry, addr_entry, RelayTier::Entry),
            descriptor_from(sk_mix, addr_mix, RelayTier::Mix),
            descriptor_from(sk_self, addr_self, RelayTier::Exit),
        ];
        let path = crypto_gotham::directory::SelectedPath {
            hops: hops.iter().collect(),
        };

        let (surb, keys) = build_surb(&mut r, &path).expect("build surb");

        let reply = b"MailboxResponse::Delivery { sealed envelopes... }".to_vec();
        let host_ep = build_client_endpoint().unwrap();
        let host_sk = clamped_sk(&mut r);
        ship_surb_reply(&host_ep, &host_sk, &surb, &reply)
            .await
            .expect("ship reply");

        let delivered = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("reply did not arrive")
            .expect("channel closed");

        let recovered = keys.open(&delivered).expect("surb open");
        assert_eq!(
            recovered, reply,
            "recovered reply must equal what the host sent"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn anonymous_mailbox_fetch_via_surb_end_to_end() {
        use crypto_gotham::mailbox::{mailbox_id_for, Mailbox, MailboxRequest, MailboxResponse};

        init();
        let mut r = ChaCha20Rng::seed_from_u64(0x0F17_C450_DB00);

        let sk_entry = clamped_sk(&mut r);
        let sk_mix = clamped_sk(&mut r);
        let sk_self = clamped_sk(&mut r);
        let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let capture: DeliveryHandler = Arc::new(move |_hop, p: Vec<u8>| {
            let _ = tx.send(p);
        });
        let addr_entry = spawn_relay(sk_entry, None).await;
        let addr_mix = spawn_relay(sk_mix, None).await;
        let addr_self = spawn_relay(sk_self, Some(capture)).await;
        let hops = [
            descriptor_from(sk_entry, addr_entry, RelayTier::Entry),
            descriptor_from(sk_mix, addr_mix, RelayTier::Mix),
            descriptor_from(sk_self, addr_self, RelayTier::Exit),
        ];
        let path = crypto_gotham::directory::SelectedPath {
            hops: hops.iter().collect(),
        };
        let (surb, keys) = build_surb(&mut r, &path).expect("build surb");

        let recipient_sk = clamped_sk(&mut r);
        let recipient_pk = PublicKey::from(&StaticSecret::from(recipient_sk)).to_bytes();
        let id = mailbox_id_for(&recipient_pk);
        let mut stored = b"a sealed envelope for the recipient".to_vec();
        stored.resize(crypto_gotham::sealed::MIN_ENVELOPE_LEN, 0);
        let mut mailbox = Mailbox::with_defaults();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        mailbox
            .deposit(id, stored.clone(), now, 0)
            .expect("deposit");
        let mailbox = Arc::new(Mutex::new(mailbox));

        let host_sk = clamped_sk(&mut r);
        let host_pk = PublicKey::from(&StaticSecret::from(host_sk)).to_bytes();
        let handler = crate::transport::make_mailbox_service_handler(host_sk, mailbox)
            .expect("service handler");

        let surb_bytes = surb.to_bytes().unwrap();
        let auth = crate::mailbox_client::fetch_auth_for(
            &recipient_sk,
            &host_pk,
            &crypto_gotham::mailbox::surb_fetch_binding(&surb_bytes),
            &id,
        );
        let req = MailboxRequest::FetchWithSurb {
            id,
            surb: surb_bytes,
            auth: Some(auth),
        };
        let apparent_sender = clamped_sk(&mut r);
        let framed_req = crate::client::GothamClient::seal_and_frame(
            &mut r,
            &host_pk,
            &apparent_sender,
            &req.to_bytes().unwrap(),
        )
        .unwrap();
        handler(Some(LOCAL), framed_req);

        let delivered = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("surb reply did not arrive")
            .expect("channel closed");
        let reply = keys.open(&delivered).expect("open surb reply");
        let resp = MailboxResponse::from_bytes(&reply).expect("parse response");
        match resp {
            MailboxResponse::Delivery { sealed, more } => {
                assert_eq!(sealed, vec![stored], "wrong envelopes recovered");
                assert!(!more);
            }
            other => panic!("expected Delivery, got {other:?}"),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn surb_fetch_keeps_a_message_too_large_for_one_reply() {
        use crypto_gotham::mailbox::{mailbox_id_for, Mailbox, MailboxRequest};

        init();
        let mut r = ChaCha20Rng::seed_from_u64(0x00BA_D515_E000);

        let sk_a = clamped_sk(&mut r);
        let sk_self = clamped_sk(&mut r);
        let hops = [
            descriptor_from(sk_a, "1.2.3.4:443".parse().unwrap(), RelayTier::Entry),
            descriptor_from(sk_self, "5.6.7.8:443".parse().unwrap(), RelayTier::Exit),
        ];
        let path = crypto_gotham::directory::SelectedPath {
            hops: hops.iter().collect(),
        };
        let (surb, _keys) = build_surb(&mut r, &path).expect("build surb");

        let recipient_sk = clamped_sk(&mut r);
        let recipient_pk = PublicKey::from(&StaticSecret::from(recipient_sk)).to_bytes();
        let id = mailbox_id_for(&recipient_pk);
        let big = vec![0xABu8; crate::client::MAX_PAYLOAD_SIZE - 8];
        let mut mailbox = Mailbox::with_defaults();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        mailbox.deposit(id, big.clone(), now, 0).expect("deposit");
        let mailbox = Arc::new(Mutex::new(mailbox));

        let host_sk = clamped_sk(&mut r);
        let host_pk = PublicKey::from(&StaticSecret::from(host_sk)).to_bytes();
        let handler =
            crate::transport::make_mailbox_service_handler(host_sk, Arc::clone(&mailbox)).unwrap();

        let surb_bytes = surb.to_bytes().unwrap();
        let auth = crate::mailbox_client::fetch_auth_for(
            &recipient_sk,
            &host_pk,
            &crypto_gotham::mailbox::surb_fetch_binding(&surb_bytes),
            &id,
        );
        let req = MailboxRequest::FetchWithSurb {
            id,
            surb: surb_bytes,
            auth: Some(auth),
        };
        let apparent_sender = clamped_sk(&mut r);
        let framed = crate::client::GothamClient::seal_and_frame(
            &mut r,
            &host_pk,
            &apparent_sender,
            &req.to_bytes().unwrap(),
        )
        .unwrap();
        handler(Some(LOCAL), framed);
        tokio::time::sleep(Duration::from_millis(500)).await;

        let (batch, more) = mailbox.lock().await.fetch_batch(&id, now, 8 * 1024 * 1024);
        assert_eq!(
            (batch, more),
            (vec![big], false),
            "a message too large for one reply stays where the owner's direct fetch finds it"
        );
    }

    #[test]
    fn surb_serialization_round_trips() {
        let mut r = ChaCha20Rng::seed_from_u64(1);
        let sk_a = clamped_sk(&mut r);
        let sk_self = clamped_sk(&mut r);
        let hops = [
            descriptor_from(sk_a, "1.2.3.4:443".parse().unwrap(), RelayTier::Entry),
            descriptor_from(sk_self, "5.6.7.8:443".parse().unwrap(), RelayTier::Exit),
        ];
        let path = crypto_gotham::directory::SelectedPath {
            hops: hops.iter().collect(),
        };
        let (surb, _keys) = build_surb(&mut r, &path).unwrap();
        let bytes = surb.to_bytes().unwrap();
        let back = Surb::from_bytes(&bytes).unwrap();
        assert_eq!(surb, back);
    }

    fn now_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn minute_now() -> u64 {
        crypto_gotham::mailbox::surb_issue_minute(now_secs())
    }

    fn envelope(tag: u8) -> Vec<u8> {
        vec![tag; crypto_gotham::sealed::MIN_ENVELOPE_LEN]
    }

    #[derive(Serialize)]
    struct StampedSurbOnTheWire {
        header: Vec<u8>,
        first_hop_ipv4: [u8; 4],
        first_hop_port: u16,
        first_hop_node_id: [u8; 32],
        reply_key: [u8; 32],
        t: u64,
    }

    fn stamped_on_the_wire(surb: &Surb, minute: u64) -> Vec<u8> {
        rmp_serde::to_vec_named(&StampedSurbOnTheWire {
            header: surb.header.clone(),
            first_hop_ipv4: surb.first_hop_ipv4,
            first_hop_port: surb.first_hop_port,
            first_hop_node_id: surb.first_hop_node_id,
            reply_key: surb.reply_key,
            t: minute,
        })
        .unwrap()
    }

    struct SurbFetchBench {
        replies: mpsc::UnboundedReceiver<Vec<u8>>,
        hops: Vec<RelayDescriptor>,
        host_sk: [u8; 32],
        host_pk: [u8; 32],
        owner_sk: [u8; 32],
        id: crypto_gotham::mailbox::MailboxId,
        mailbox: Arc<Mutex<crypto_gotham::mailbox::Mailbox>>,
        handler: DeliveryHandler,
    }

    async fn surb_fetch_bench(r: &mut ChaCha20Rng) -> SurbFetchBench {
        surb_fetch_bench_with(r, crypto_gotham::mailbox::MailboxPolicy::default()).await
    }

    async fn surb_fetch_bench_with(
        r: &mut ChaCha20Rng,
        policy: crypto_gotham::mailbox::MailboxPolicy,
    ) -> SurbFetchBench {
        init();
        let sk_entry = clamped_sk(r);
        let sk_mix = clamped_sk(r);
        let sk_owner_node = clamped_sk(r);
        let (tx, replies) = mpsc::unbounded_channel::<Vec<u8>>();
        let capture: DeliveryHandler = Arc::new(move |_hop, p: Vec<u8>| {
            let _ = tx.send(p);
        });
        let addr_entry = spawn_relay(sk_entry, None).await;
        let addr_mix = spawn_relay(sk_mix, None).await;
        let addr_owner = spawn_relay(sk_owner_node, Some(capture)).await;
        let hops = vec![
            descriptor_from(sk_entry, addr_entry, RelayTier::Entry),
            descriptor_from(sk_mix, addr_mix, RelayTier::Mix),
            descriptor_from(sk_owner_node, addr_owner, RelayTier::Exit),
        ];
        let owner_sk = clamped_sk(r);
        let owner_pk = PublicKey::from(&StaticSecret::from(owner_sk)).to_bytes();
        let id = crypto_gotham::mailbox::mailbox_id_for_deposit(&owner_pk, now_secs());
        let mailbox = Arc::new(Mutex::new(crypto_gotham::mailbox::Mailbox::new(policy)));
        let host_sk = clamped_sk(r);
        let host_pk = PublicKey::from(&StaticSecret::from(host_sk)).to_bytes();
        let handler =
            crate::transport::make_mailbox_service_handler(host_sk, Arc::clone(&mailbox)).unwrap();
        SurbFetchBench {
            replies,
            hops,
            host_sk,
            host_pk,
            owner_sk,
            id,
            mailbox,
            handler,
        }
    }

    impl SurbFetchBench {
        fn request(&self, r: &mut ChaCha20Rng, issued_minute: Option<u64>) -> (Vec<u8>, SurbKeys) {
            let path = crypto_gotham::directory::SelectedPath {
                hops: self.hops.iter().collect(),
            };
            let (surb, keys) = build_surb(r, &path).unwrap();
            let surb_bytes = match issued_minute {
                Some(minute) => stamped_on_the_wire(&surb, minute),
                None => surb.to_bytes().unwrap(),
            };
            let auth = crate::mailbox_client::fetch_auth_for(
                &self.owner_sk,
                &self.host_pk,
                &crypto_gotham::mailbox::surb_fetch_binding(&surb_bytes),
                &self.id,
            );
            let request = crypto_gotham::mailbox::MailboxRequest::FetchWithSurb {
                id: self.id,
                surb: surb_bytes,
                auth: Some(auth),
            };
            let apparent_sender = clamped_sk(r);
            let framed = crate::client::GothamClient::seal_and_frame(
                r,
                &self.host_pk,
                &apparent_sender,
                &request.to_bytes().unwrap(),
            )
            .unwrap();
            (framed, keys)
        }

        async fn deposit(&self, tag: u8) {
            self.mailbox
                .lock()
                .await
                .deposit(self.id, envelope(tag), now_secs(), 0)
                .unwrap();
        }

        async fn pending(&self) -> usize {
            self.mailbox.lock().await.pending(&self.id, now_secs())
        }

        async fn settle(&self) {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }

        async fn delivered(&mut self, keys: &SurbKeys) -> Vec<Vec<u8>> {
            let packet = tokio::time::timeout(Duration::from_secs(5), self.replies.recv())
                .await
                .expect("the reply comes back along the SURB")
                .expect("channel open");
            let reply = keys.open(&packet).expect("the owner's keys open it");
            match crypto_gotham::mailbox::MailboxResponse::from_bytes(&reply).unwrap() {
                crypto_gotham::mailbox::MailboxResponse::Delivery { sealed, .. } => sealed,
                other => panic!("expected a delivery, got {other:?}"),
            }
        }

        fn request_with(&self, r: &mut ChaCha20Rng, surb: &Surb) -> Vec<u8> {
            let surb_bytes = surb.to_bytes().unwrap();
            let auth = crate::mailbox_client::fetch_auth_for(
                &self.owner_sk,
                &self.host_pk,
                &crypto_gotham::mailbox::surb_fetch_binding(&surb_bytes),
                &self.id,
            );
            let request = crypto_gotham::mailbox::MailboxRequest::FetchWithSurb {
                id: self.id,
                surb: surb_bytes,
                auth: Some(auth),
            };
            let apparent_sender = clamped_sk(r);
            crate::client::GothamClient::seal_and_frame(
                r,
                &self.host_pk,
                &apparent_sender,
                &request.to_bytes().unwrap(),
            )
            .unwrap()
        }

        fn reply_block(&self, r: &mut ChaCha20Rng) -> (Surb, SurbKeys) {
            let path = crypto_gotham::directory::SelectedPath {
                hops: self.hops.iter().collect(),
            };
            build_surb(r, &path).unwrap()
        }

        fn refusing_unstamped(mut self) -> Self {
            self.handler = crate::transport::make_mailbox_service_handler_with(
                self.host_sk,
                Arc::clone(&self.mailbox),
                true,
            )
            .unwrap();
            self
        }

        async fn restart(&mut self) {
            let snap = self.mailbox.lock().await.snapshot();
            let on_disk = rmp_serde::to_vec_named(&snap).unwrap();
            let restored = crypto_gotham::mailbox::Mailbox::from_snapshot(
                crypto_gotham::mailbox::MailboxPolicy::default(),
                rmp_serde::from_slice(&on_disk).unwrap(),
                now_secs(),
            );
            self.mailbox = Arc::new(Mutex::new(restored));
            self.handler = crate::transport::make_mailbox_service_handler(
                self.host_sk,
                Arc::clone(&self.mailbox),
            )
            .unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_reply_block_naming_a_refused_next_hop_is_not_dialled_and_the_mail_stays() {
        let mut r = ChaCha20Rng::seed_from_u64(0x0F73_0009);
        let mut bench = surb_fetch_bench(&mut r).await;
        let hops = Arc::new(crate::NextHops::public_only());
        bench.handler = crate::transport::make_mailbox_service_handler_within(
            bench.host_sk,
            Arc::clone(&bench.mailbox),
            false,
            Arc::clone(&hops),
        )
        .unwrap();
        bench.deposit(1).await;
        let (framed, _keys) = bench.request(&mut r, Some(minute_now()));
        (bench.handler)(Some(LOCAL), framed);
        bench.settle().await;
        assert_eq!(hops.take_refused().not_public, 1);
        assert_eq!(bench.pending().await, 1);
        assert!(bench.replies.try_recv().is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_replayed_surb_fetch_cannot_drain_mail_that_arrived_after_it() {
        let mut r = ChaCha20Rng::seed_from_u64(0x0F73_0001);
        let mut bench = surb_fetch_bench(&mut r).await;
        bench.deposit(1).await;
        let (framed, keys) = bench.request(&mut r, Some(minute_now()));
        (bench.handler)(Some(LOCAL), framed.clone());
        assert_eq!(bench.delivered(&keys).await, vec![envelope(1)]);

        bench.deposit(2).await;
        (bench.handler)(Some(LOCAL), framed);
        bench.settle().await;
        assert_eq!(
            bench.pending().await,
            1,
            "a relay on the forward path that replays the owner's fetch must not drain \
             the mail that arrived after it"
        );

        let (next, next_keys) = bench.request(&mut r, Some(minute_now()));
        (bench.handler)(Some(LOCAL), next);
        assert_eq!(
            bench.delivered(&next_keys).await,
            vec![envelope(2)],
            "the owner's next fetch gets it"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_surb_fetch_held_back_or_dated_ahead_drains_nothing() {
        use crypto_gotham::mailbox::{SURB_STAMP_MAX_AGE_MINUTES, SURB_STAMP_MAX_LEAD_MINUTES};
        let mut r = ChaCha20Rng::seed_from_u64(0x0F73_0002);
        let bench = surb_fetch_bench(&mut r).await;
        bench.deposit(1).await;
        let minute = minute_now();
        for stamp in [
            minute - SURB_STAMP_MAX_AGE_MINUTES - 1,
            minute + SURB_STAMP_MAX_LEAD_MINUTES + 2,
        ] {
            let (framed, _keys) = bench.request(&mut r, Some(stamp));
            (bench.handler)(Some(LOCAL), framed);
        }
        bench.settle().await;
        assert_eq!(
            bench.pending().await,
            1,
            "a fetch held back past the window, or dated ahead of it, drains nothing"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_replay_after_the_host_restarts_drains_nothing() {
        let mut r = ChaCha20Rng::seed_from_u64(0x0F73_0003);
        let mut bench = surb_fetch_bench(&mut r).await;
        bench.deposit(1).await;
        let (framed, keys) = bench.request(&mut r, Some(minute_now()));
        (bench.handler)(Some(LOCAL), framed.clone());
        assert_eq!(bench.delivered(&keys).await, vec![envelope(1)]);

        bench.restart().await;
        bench.deposit(2).await;
        (bench.handler)(Some(LOCAL), framed);
        bench.settle().await;
        assert_eq!(
            bench.pending().await,
            1,
            "a restarted host no longer remembers what it served and must refuse \
             anything it may have served"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_unstamped_fetch_from_a_released_app_is_still_served() {
        let mut r = ChaCha20Rng::seed_from_u64(0x0F73_0004);
        let mut bench = surb_fetch_bench(&mut r).await;
        bench.deposit(1).await;
        let (framed, keys) = bench.request(&mut r, None);
        (bench.handler)(Some(LOCAL), framed);
        assert_eq!(bench.delivered(&keys).await, vec![envelope(1)]);
        assert_eq!(bench.pending().await, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_host_told_to_refuse_unstamped_fetches_refuses_them() {
        let mut r = ChaCha20Rng::seed_from_u64(0x0F73_0005);
        let mut bench = surb_fetch_bench(&mut r).await.refusing_unstamped();
        bench.deposit(1).await;
        let (unstamped, _keys) = bench.request(&mut r, None);
        (bench.handler)(Some(LOCAL), unstamped);
        bench.settle().await;
        assert_eq!(
            bench.pending().await,
            1,
            "the form that cannot be told from its replay is refused"
        );
        let (stamped, keys) = bench.request(&mut r, Some(minute_now()));
        (bench.handler)(Some(LOCAL), stamped);
        assert_eq!(bench.delivered(&keys).await, vec![envelope(1)]);
    }

    const SENDER: &str = "203.0.113.9";

    async fn fill_the_senders_share(bench: &SurbFetchBench, share: u8, ttl: u64) -> u64 {
        let now = now_secs();
        let sender = crypto_gotham::mailbox::Depositor::Direct(SENDER.parse().unwrap());
        let mut mb = bench.mailbox.lock().await;
        for tag in 0..share {
            mb.deposit_from(sender, bench.id, envelope(tag), now, ttl)
                .unwrap();
        }
        assert_eq!(
            mb.deposit_from(sender, bench.id, envelope(share), now, ttl),
            Err(crypto_gotham::mailbox::DepositError::QuotaExceeded)
        );
        now
    }

    async fn assert_the_share_and_expiry_are_as_they_were(
        bench: &SurbFetchBench,
        share: u8,
        deposited_at: u64,
        ttl: u64,
    ) {
        let sender = crypto_gotham::mailbox::Depositor::Direct(SENDER.parse().unwrap());
        let mut mb = bench.mailbox.lock().await;
        assert_eq!(
            mb.pending(&bench.id, deposited_at),
            usize::from(share),
            "nothing is lost"
        );
        assert_eq!(
            mb.deposit_from(sender, bench.id, envelope(share), deposited_at, ttl),
            Err(crypto_gotham::mailbox::DepositError::QuotaExceeded),
            "the sender's share is still charged with what it deposited"
        );
        assert_eq!(
            mb.pending(&bench.id, deposited_at + ttl),
            0,
            "and what it deposited still expires when it was due to"
        );
    }

    fn surb_fetch_policy(share: u8) -> crypto_gotham::mailbox::MailboxPolicy {
        crypto_gotham::mailbox::MailboxPolicy {
            max_entries_per_source: usize::from(share),
            min_entries_per_hop: 0,
            min_bytes_per_hop: 0,
            ..crypto_gotham::mailbox::MailboxPolicy::default()
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_reply_block_that_cannot_carry_a_reply_leaves_the_mailbox_as_it_was() {
        const SHARE: u8 = 4;
        const TTL: u64 = 3600;
        let mut r = ChaCha20Rng::seed_from_u64(0x0F84_0101);
        let bench = surb_fetch_bench_with(&mut r, surb_fetch_policy(SHARE)).await;
        let deposited_at = fill_the_senders_share(&bench, SHARE, TTL).await;
        let (mut surb, _keys) = bench.reply_block(&mut r);
        surb.header = vec![0u8; 10];
        (bench.handler)(Some(LOCAL), bench.request_with(&mut r, &surb));
        let (mut nowhere, _keys) = bench.reply_block(&mut r);
        nowhere.first_hop_ipv4 = [0, 0, 0, 0];
        (bench.handler)(Some(LOCAL), bench.request_with(&mut r, &nowhere));
        bench.settle().await;
        assert_the_share_and_expiry_are_as_they_were(&bench, SHARE, deposited_at, TTL).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_reply_that_cannot_be_shipped_gives_the_batch_back_as_it_was() {
        const SHARE: u8 = 4;
        const TTL: u64 = 3600;
        let mut r = ChaCha20Rng::seed_from_u64(0x0F84_0102);
        let mut bench = surb_fetch_bench_with(&mut r, surb_fetch_policy(SHARE)).await;
        let deposited_at = fill_the_senders_share(&bench, SHARE, TTL).await;
        let (mut wrong_key, _keys) = bench.reply_block(&mut r);
        wrong_key.first_hop_node_id = [0x42; 32];
        (bench.handler)(Some(LOCAL), bench.request_with(&mut r, &wrong_key));
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_the_share_and_expiry_are_as_they_were(&bench, SHARE, deposited_at, TTL).await;

        let (surb, keys) = bench.reply_block(&mut r);
        (bench.handler)(Some(LOCAL), bench.request_with(&mut r, &surb));
        assert_eq!(
            bench.delivered(&keys).await,
            (0..SHARE).map(envelope).collect::<Vec<_>>(),
            "the owner's next fetch gets the batch, in order"
        );
        let sender = crypto_gotham::mailbox::Depositor::Direct(SENDER.parse().unwrap());
        assert_eq!(
            bench.mailbox.lock().await.deposit_from(
                sender,
                bench.id,
                envelope(9),
                deposited_at,
                TTL
            ),
            Ok(()),
            "and the share is given back once the batch has really left"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_surb_fetch_answers_with_what_one_reply_can_carry() {
        let mut r = ChaCha20Rng::seed_from_u64(0x0F84_0103);
        let mut bench = surb_fetch_bench(&mut r).await;
        let now = now_secs();
        let random: Vec<Vec<u8>> = (0..12)
            .map(|_| {
                let mut e = vec![0u8; 400];
                r.fill_bytes(&mut e);
                e
            })
            .collect();
        {
            let mut mb = bench.mailbox.lock().await;
            for e in &random {
                mb.deposit(bench.id, e.clone(), now, 0).unwrap();
            }
        }
        let mut received = Vec::new();
        for _ in 0..random.len() {
            if received.len() == random.len() {
                break;
            }
            let (surb, keys) = bench.reply_block(&mut r);
            (bench.handler)(Some(LOCAL), bench.request_with(&mut r, &surb));
            let batch = bench.delivered(&keys).await;
            assert!(!batch.is_empty(), "every fetch carries something");
            received.extend(batch);
        }
        assert_eq!(
            received, random,
            "envelopes of random bytes, whose encoding is up to twice their size, all \
             come back through SURB replies, in order"
        );
        assert_eq!(bench.pending().await, 0);
    }

    #[derive(Serialize, Deserialize)]
    struct SurbAsBuiltBy245 {
        header: Vec<u8>,
        first_hop_ipv4: [u8; 4],
        first_hop_port: u16,
        first_hop_node_id: [u8; 32],
        reply_key: [u8; 32],
    }

    fn two_hop_surb(r: &mut ChaCha20Rng) -> Surb {
        let hops = [
            descriptor_from(
                clamped_sk(r),
                "1.2.3.4:443".parse().unwrap(),
                RelayTier::Entry,
            ),
            descriptor_from(
                clamped_sk(r),
                "5.6.7.8:443".parse().unwrap(),
                RelayTier::Exit,
            ),
        ];
        let path = crypto_gotham::directory::SelectedPath {
            hops: hops.iter().collect(),
        };
        build_surb(r, &path).unwrap().0
    }

    #[test]
    fn the_stamp_is_what_new_hosts_read_and_released_hosts_skip() {
        let mut r = ChaCha20Rng::seed_from_u64(0x0F73_0006);
        let surb = two_hop_surb(&mut r);
        let as_245 = SurbAsBuiltBy245 {
            header: surb.header.clone(),
            first_hop_ipv4: surb.first_hop_ipv4,
            first_hop_port: surb.first_hop_port,
            first_hop_node_id: surb.first_hop_node_id,
            reply_key: surb.reply_key,
        };
        assert_eq!(
            surb.to_bytes().unwrap(),
            rmp_serde::to_vec_named(&as_245).unwrap(),
            "an unstamped SURB is byte for byte what 2.4.5 sends"
        );
        let minute = minute_now();
        let stamped = surb.clone().stamped(minute).to_bytes().unwrap();
        assert_eq!(
            stamped,
            stamped_on_the_wire(&surb, minute),
            "the stamp travels as the field a mailbox host reads"
        );
        assert_eq!(
            Surb::from_bytes(&stamped).unwrap().issued_minute(),
            Some(minute)
        );
        assert_eq!(
            Surb::from_bytes(&surb.to_bytes().unwrap())
                .unwrap()
                .issued_minute(),
            None
        );
        let read_by_012: SurbAsBuiltBy245 =
            rmp_serde::from_slice(&stamped).expect("a 0.12 host still reads a stamped SURB");
        assert_eq!(read_by_012.reply_key, surb.reply_key);
        assert_eq!(read_by_012.header, surb.header);
        assert_ne!(
            crypto_gotham::mailbox::surb_fetch_binding(&stamped),
            crypto_gotham::mailbox::surb_fetch_binding(&surb.to_bytes().unwrap()),
            "the possession proof covers the stamp"
        );
    }

    fn fetch_request_len(surb: &Surb, filler: u8) -> usize {
        crypto_gotham::mailbox::MailboxRequest::FetchWithSurb {
            id: [filler; 32],
            surb: surb.to_bytes().unwrap(),
            auth: Some(crypto_gotham::mailbox::FetchAuth {
                pk: [filler; 32],
                tag: [filler; 32],
            }),
        }
        .to_bytes()
        .unwrap()
        .len()
    }

    #[test]
    fn the_stamp_costs_at_most_thirteen_bytes_of_a_fetch() {
        for filler in [0x00u8, 0x7F, 0x80, 0xFF] {
            let surb = Surb {
                header: vec![filler; crypto_gotham::header::HEADER_LEN],
                first_hop_ipv4: [198, 51, 100, 1],
                first_hop_port: 443,
                first_hop_node_id: [filler; 32],
                reply_key: [filler; 32],
                issued_minute: None,
            };
            let unstamped = fetch_request_len(&surb, filler);
            for minute in [
                0u64,
                0x7F,
                0x80,
                0xFFFF,
                minute_now(),
                0x8080_8080,
                u64::from(u32::MAX),
            ] {
                let stamped = fetch_request_len(&surb.clone().stamped(minute), filler);
                assert!(
                    stamped - unstamped <= 13,
                    "filler {filler:#x}, minute {minute}: the stamp took {} bytes",
                    stamped - unstamped
                );
            }
        }
    }
}

#[cfg(test)]
mod surb_rendezvous_tests {
    use super::*;
    use crypto_gotham::directory::{RelayDescriptor, RelayTier, SelectedPath};

    fn relay(name: u8, rendezvous: Option<&str>) -> RelayDescriptor {
        RelayDescriptor {
            id_pubkey_hex: hex::encode([name; 32]),
            kem_pubkey_hex: hex::encode([name.wrapping_add(1); 32]),
            addr: format!("10.0.0.{name}:443"),
            tier: RelayTier::Mix,
            country: None,
            asn: None,
            operator: Some(format!("op{name}")),
            uptime_pct: Some(99.0),
            mailbox: false,
            rendezvous: rendezvous.map(str::to_string),
            rendezvous_capable: rendezvous.is_none(),
        }
    }

    #[test]
    fn a_reply_path_can_end_on_a_rendezvous_hosted_node() {
        let entry = relay(1, None);
        let mid = relay(2, None);
        let r = relay(3, None);
        let me = relay(4, Some("10.0.0.3:443"));

        let hops = vec![&entry, &mid, &r, &me];
        let path = SelectedPath { hops };
        let mut rng = rand::rngs::OsRng;

        let (surb, keys) = build_surb(&mut rng, &path).expect("a rendezvous terminus must build");
        assert_eq!(keys.payload_keys.len(), 4);
        assert_eq!(surb.first_hop_ipv4, [10, 0, 0, 1]);
        assert_eq!(surb.first_hop_port, 443);
    }

    #[test]
    fn a_rendezvous_hosted_first_hop_is_refused() {
        let first = relay(1, Some("10.0.0.9:443"));
        let mid = relay(2, None);
        let last = relay(3, None);
        let path = SelectedPath {
            hops: vec![&first, &mid, &last],
        };
        assert!(build_surb(&mut rand::rngs::OsRng, &path).is_err());
    }

    #[test]
    fn an_ordinary_reply_path_is_untouched() {
        let a = relay(1, None);
        let b = relay(2, None);
        let c = relay(3, None);
        let path = SelectedPath {
            hops: vec![&a, &b, &c],
        };
        assert!(build_surb(&mut rand::rngs::OsRng, &path).is_ok());
    }
}
