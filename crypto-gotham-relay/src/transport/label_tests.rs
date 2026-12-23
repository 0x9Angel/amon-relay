// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
// Copyright (C) 2026 0x9Angel.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use crypto_gotham::mailbox::{mailbox_id_for, Mailbox, MailboxPolicy};
use crypto_gotham_directory::{AuthoritySet, Roster};
use ed25519_dalek::SigningKey;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use x25519_dalek::{PublicKey, StaticSecret};

use super::tests::one_hop_packet;
use super::*;
use crate::mailbox_client::MailboxClient;

const BOTH: [Label; 2] = [Label::Neutral, Label::Former];

fn key(seed: u8) -> [u8; 32] {
    let mut sk = [seed; 32];
    sk[0] &= 248;
    sk[31] &= 127;
    sk[31] |= 64;
    sk
}

fn public(sk: [u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(sk)).to_bytes()
}

struct FullRelay {
    addr: SocketAddr,
    pk: [u8; 32],
    delivered: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
}

const RELAY_SEED: u8 = 0x11;
const AUTHORITY_SEED: u8 = 0x22;

fn full_relay(limits: crate::limits::ServeLimits) -> FullRelay {
    crate::init_crypto();
    let sk = key(RELAY_SEED);
    let endpoint = build_server_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    let (tx, delivered) = tokio::sync::mpsc::unbounded_channel();
    let delivery: DeliveryHandler = Arc::new(move |_, body| {
        let _ = tx.send(body);
    });
    let authority = SigningKey::from_bytes(&[7u8; 32]).verifying_key();
    let services = RelayServices {
        delivery: Some(delivery),
        mailbox: Some(Arc::new(Mutex::new(Mailbox::new(MailboxPolicy::default())))),
        gossip: Some(GossipService {
            roster: Arc::new(Mutex::new(Roster::new())),
            authority_set: Arc::new(AuthoritySet::new(&[authority], 1).unwrap()),
        }),
        rendezvous_queriers: Some(querier_keys(Some(public(key(AUTHORITY_SEED))))),
        next_hops: Default::default(),
    };
    let relay = Arc::new(Mutex::new(Relay::new(sk, 1024, Duration::from_secs(60), 0)));
    tokio::spawn(async move {
        let _ = serve_endpoint_with_limits(
            endpoint,
            crate::StaticKey::new(&sk),
            relay,
            services,
            limits,
        )
        .await;
    });
    FullRelay {
        addr,
        pk: public(sk),
        delivered,
    }
}

#[tokio::test]
async fn the_mixnet_is_served_under_both_labels() {
    let mut relay = full_relay(Default::default());
    let mut rng = ChaCha20Rng::seed_from_u64(1);
    for (n, label) in BOTH.into_iter().enumerate() {
        let packet = one_hop_packet(&mut rng, relay.pk, &[n as u8 + 1; 16]);
        let endpoint = build_client_endpoint().unwrap();
        forward_packet_as(&endpoint, relay.addr, &relay.pk, &key(0x31), &packet, label)
            .await
            .unwrap();
        let body = tokio::time::timeout(Duration::from_secs(5), relay.delivered.recv())
            .await
            .expect("delivered in time")
            .expect("delivery channel open");
        assert_eq!(&body[..16], &[n as u8 + 1; 16], "{label:?}");
        probe_relay_liveness_as(
            relay.addr,
            &relay.pk,
            &key(0x32),
            Duration::from_secs(5),
            label,
        )
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn the_mailbox_is_served_under_both_labels() {
    let relay = full_relay(Default::default());
    let mut rng = ChaCha20Rng::seed_from_u64(2);
    for (n, label) in BOTH.into_iter().enumerate() {
        let recipient = key(0x40 + n as u8);
        let mailbox = mailbox_id_for(&public(recipient));
        let client = MailboxClient::new(&mut rng).unwrap().with_label(label);
        let mut sealed = b"sealed".to_vec();
        sealed.resize(crypto_gotham::sealed::MIN_ENVELOPE_LEN, 0);
        client
            .deposit(relay.addr, &relay.pk, mailbox, sealed.clone(), 3600)
            .await
            .unwrap();
        let got = client
            .fetch_all(relay.addr, &relay.pk, mailbox, &recipient)
            .await
            .unwrap();
        assert_eq!(got, vec![sealed], "{label:?}");
    }
}

#[tokio::test]
async fn gossip_is_served_under_both_labels() {
    let relay = full_relay(Default::default());
    for label in BOTH {
        let endpoint = build_gossip_client_endpoint().unwrap();
        let conn = connect_relay(&endpoint, relay.addr, Service::Gossip, label)
            .await
            .unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let mut noise = noise_initiator_handshake(&key(0x33), &relay.pk, &mut send, &mut recv)
            .await
            .unwrap();
        let ours = rmp_serde::to_vec_named(&Roster::new()).unwrap();
        write_noise_blob(&mut noise, &mut send, &ours)
            .await
            .unwrap();
        let theirs = tokio::time::timeout(
            Duration::from_secs(5),
            read_noise_blob_capped(&mut noise, &mut recv, MAX_GOSSIP_FRAME),
        )
        .await
        .expect("answered in time")
        .unwrap();
        rmp_serde::from_slice::<Roster>(&theirs).unwrap();
    }
}

async fn hosted(relay: &FullRelay, label: Label, peer: [u8; 32]) -> bool {
    let endpoint = build_mailbox_client_endpoint().unwrap();
    let conn = match label {
        Label::Neutral => connect_relay(&endpoint, relay.addr, Service::RendezvousQuery, label)
            .await
            .unwrap(),
        Label::Former => {
            let endpoint = client_endpoint(client_config(RENDEZVOUS_QUERY_ALPN, None).unwrap());
            connect_relay(
                &endpoint.unwrap(),
                relay.addr,
                Service::RendezvousQuery,
                label,
            )
            .await
            .unwrap()
        }
    };
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let mut noise =
        noise_ik_initiator_handshake(&key(AUTHORITY_SEED), &relay.pk, &mut send, &mut recv)
            .await
            .unwrap();
    write_one_noise_msg(&mut noise, &mut send, &peer)
        .await
        .unwrap();
    let mut buf = Vec::new();
    let n = read_one_noise_msg(&mut noise, &mut recv, &mut buf)
        .await
        .unwrap();
    conn.close(0u32.into(), b"done");
    n >= 1 && buf.first() == Some(&1u8)
}

#[tokio::test]
async fn rendezvous_and_its_query_are_served_under_both_labels() {
    let relay = full_relay(Default::default());
    for (n, label) in BOTH.into_iter().enumerate() {
        let sk = key(0x50 + n as u8);
        assert!(!hosted(&relay, label, public(sk)).await);
        let (tx, _rx) = tokio::sync::mpsc::channel(4);
        let tunnel = tokio::spawn(crate::rendezvous::run_rendezvous_client_as(
            relay.addr,
            relay.pk,
            crate::StaticKey::new(&sk),
            tx,
            label,
        ));
        let mut registered = false;
        for _ in 0..100 {
            if hosted(&relay, label, public(sk)).await {
                registered = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tunnel.abort();
        assert!(registered, "{label:?}");
    }
}

async fn neutral_connection(relay: &FullRelay) -> (Endpoint, quinn::Connection) {
    let endpoint = client_endpoint(client_config(NEUTRAL_ALPN, None).unwrap()).unwrap();
    let conn = endpoint
        .connect(relay.addr, "127.0.0.1")
        .unwrap()
        .await
        .unwrap();
    (endpoint, conn)
}

async fn close_code(conn: &quinn::Connection) -> u64 {
    match tokio::time::timeout(Duration::from_secs(9), conn.closed())
        .await
        .expect("the relay closes the connection")
    {
        quinn::ConnectionError::ApplicationClosed(close) => close.error_code.into_inner(),
        other => panic!("closed otherwise: {other:?}"),
    }
}

async fn send_service_bytes(conn: &quinn::Connection, bytes: &[u8]) {
    let mut stream = conn.open_uni().await.unwrap();
    stream.write_all(bytes).await.unwrap();
    stream.finish().unwrap();
}

#[tokio::test]
async fn an_unknown_byte_two_bytes_or_an_empty_stream_close_the_connection() {
    let relay = full_relay(Default::default());
    for bytes in [&[0u8][..], &[6], &[255], &[1, 1], &[]] {
        let (_endpoint, conn) = neutral_connection(&relay).await;
        send_service_bytes(&conn, bytes).await;
        assert_eq!(
            close_code(&conn).await,
            u64::from(CLOSE_NO_SERVICE),
            "{bytes:?}"
        );
    }
}

#[tokio::test]
async fn silence_is_closed_after_five_seconds_and_holds_its_place_until_then() {
    let relay = full_relay(crate::limits::ServeLimits {
        max_per_source: 1,
        ..Default::default()
    });
    let started = Instant::now();
    let (_endpoint, silent) = neutral_connection(&relay).await;
    let (_other_endpoint, other) = neutral_connection(&relay).await;
    assert_eq!(close_code(&other).await, u64::from(CLOSE_BUSY));
    assert_eq!(close_code(&silent).await, u64::from(CLOSE_NO_SERVICE));
    assert!(started.elapsed() >= Duration::from_millis(4_900));
    let (_endpoint, next) = neutral_connection(&relay).await;
    send_service_bytes(&next, &[Service::Mixnet as u8]).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(500), next.closed())
            .await
            .is_err()
    );
}

type Seen = Arc<StdMutex<Vec<(Option<String>, Vec<Vec<u8>>)>>>;

#[derive(Debug)]
struct Recorder {
    seen: Seen,
    answer: Arc<CertifiedKey>,
}

impl ResolvesServerCert for Recorder {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let alpn = hello
            .alpn()
            .map(|names| names.map(<[u8]>::to_vec).collect())
            .unwrap_or_default();
        self.seen
            .lock()
            .unwrap()
            .push((hello.server_name().map(str::to_owned), alpn));
        Some(Arc::clone(&self.answer))
    }
}

#[tokio::test]
async fn the_neutral_client_shows_h3_and_no_server_name() {
    crate::init_crypto();
    let (cert, private) = make_self_signed_cert().unwrap();
    let signer = rustls::crypto::ring::sign::any_supported_type(&private).unwrap();
    let seen: Seen = Seen::default();
    let mut crypto = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Recorder {
            seen: Arc::clone(&seen),
            answer: Arc::new(CertifiedKey::new(vec![cert], signer)),
        }));
    crypto.alpn_protocols = vec![NEUTRAL_ALPN.to_vec(), MIXNET_ALPN.to_vec()];
    let config = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(crypto).unwrap()));
    let server = Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(async move {
        while let Some(incoming) = server.accept().await {
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await {
                    conn.closed().await;
                }
            });
        }
    });
    let endpoint = build_client_endpoint().unwrap();
    for service in [
        Service::Mixnet,
        Service::Mailbox,
        Service::Gossip,
        Service::Rendezvous,
        Service::RendezvousQuery,
    ] {
        seen.lock().unwrap().clear();
        let config = neutral_client_config(service).unwrap();
        let conn = endpoint
            .connect_with(config, addr, &addr.ip().to_string())
            .unwrap()
            .await
            .unwrap();
        drop(conn);
        assert_eq!(*seen.lock().unwrap(), vec![(None, vec![b"h3".to_vec()])]);
    }
    seen.lock().unwrap().clear();
    let _former = connect_relay(&endpoint, addr, Service::Mixnet, Label::Former)
        .await
        .unwrap();
    assert_eq!(
        *seen.lock().unwrap(),
        vec![(
            Some(FORMER_SERVER_NAME.to_owned()),
            vec![MIXNET_ALPN.to_vec()]
        )]
    );
}

#[test]
fn the_certificate_does_not_name_the_network() {
    let (cert, _) = make_self_signed_cert().unwrap();
    assert!(!cert
        .as_ref()
        .windows(6)
        .any(|w| w.eq_ignore_ascii_case(b"gotham")));
}

#[test]
fn the_service_bytes_never_change() {
    for (byte, service) in [
        (1, Service::Mixnet),
        (2, Service::Mailbox),
        (3, Service::Gossip),
        (4, Service::Rendezvous),
        (5, Service::RendezvousQuery),
    ] {
        assert_eq!(service as u8, byte);
        assert_eq!(Service::from_byte(byte), Some(service));
    }
    assert!((0..=u8::MAX)
        .filter(|b| !(1..=5).contains(b))
        .all(|b| Service::from_byte(b).is_none()));
}

#[tokio::test]
async fn a_former_relay_refuses_the_neutral_label_and_still_answers_the_former_one() {
    crate::init_crypto();
    let sk = key(0x61);
    let (cert, private) = make_self_signed_cert().unwrap();
    let mut crypto = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], private)
        .unwrap();
    crypto.alpn_protocols = vec![MIXNET_ALPN.to_vec()];
    let config = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(crypto).unwrap()));
    let server = Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = server.local_addr().unwrap();
    let relay = Arc::new(Mutex::new(Relay::new(sk, 64, Duration::from_secs(60), 0)));
    let pool = Arc::new(ConnectionPool::new(
        build_client_endpoint().unwrap(),
        crate::StaticKey::new(&sk),
    ));
    tokio::spawn(async move {
        while let Some(incoming) = server.accept().await {
            let (relay, pool) = (Arc::clone(&relay), Arc::clone(&pool));
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await {
                    let _ =
                        serve_connection(conn, crate::StaticKey::new(&sk), relay, pool, None).await;
                }
            });
        }
    });
    let pk = public(sk);
    let limit = Duration::from_secs(5);
    probe_relay_liveness_as(addr, &pk, &[1u8; 32], limit, Label::Former)
        .await
        .unwrap();
    let refused = probe_relay_liveness_as(addr, &pk, &[1u8; 32], limit, Label::Neutral)
        .await
        .unwrap_err();
    assert!(
        matches!(refused, TransportError::Connection(_)),
        "{refused:?}"
    );
}
