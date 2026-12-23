// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
// Copyright (C) 2026 0x9Angel.

use std::net::SocketAddr;
use std::time::Duration;

use crypto_gotham::mailbox::{
    fetch_auth_tag, FetchAuth, MailboxId, MailboxRequest, MailboxResponse, MailboxWireError,
    MAX_MAILBOX_FRAME,
};
use quinn::{Connection, Endpoint, RecvStream, SendStream};
use rand::{CryptoRng, RngCore};
use snow::TransportState;
use zeroize::ZeroizeOnDrop;

use crate::transport::{
    build_mailbox_client_endpoint, connect_relay, noise_initiator_handshake_bound,
    read_noise_blob_bounded, write_noise_blob, Label, ReadBounds, Service, TransportError,
};

#[derive(ZeroizeOnDrop)]
pub struct MailboxClient {
    #[zeroize(skip)]
    label: Label,
    #[zeroize(skip)]
    endpoint: Endpoint,
    client_sk: [u8; 32],
    #[zeroize(skip)]
    reply_timeout: Duration,
    #[zeroize(skip)]
    round_limit: Duration,
}

pub const DEFAULT_REPLY_TIMEOUT: Duration = Duration::from_secs(30);

pub const DEFAULT_ROUND_LIMIT: Duration = Duration::from_secs(600);

impl MailboxClient {
    pub fn new<R: CryptoRng + RngCore>(rng: &mut R) -> Result<Self, TransportError> {
        let mut sk = [0u8; 32];
        rng.fill_bytes(&mut sk);
        sk[0] &= 248;
        sk[31] &= 127;
        sk[31] |= 64;
        Ok(Self {
            endpoint: build_mailbox_client_endpoint()?,
            label: Label::default(),
            client_sk: sk,
            reply_timeout: DEFAULT_REPLY_TIMEOUT,
            round_limit: DEFAULT_ROUND_LIMIT,
        })
    }

    #[must_use]
    pub fn with_label(mut self, label: Label) -> Self {
        self.label = label;
        self
    }

    #[must_use]
    pub fn with_reply_timeout(mut self, timeout: Duration) -> Self {
        self.reply_timeout = timeout;
        self
    }

    #[must_use]
    pub fn with_round_limit(mut self, limit: Duration) -> Self {
        self.round_limit = limit;
        self
    }

    async fn open(
        &self,
        relay_addr: SocketAddr,
        relay_pk: &[u8; 32],
    ) -> Result<(Connection, SendStream, RecvStream, TransportState, Vec<u8>), MailboxClientError>
    {
        tokio::time::timeout(self.reply_timeout, async {
            let conn =
                connect_relay(&self.endpoint, relay_addr, Service::Mailbox, self.label).await?;
            let (mut send, mut recv) = conn.open_bi().await.map_err(TransportError::Connection)?;
            let (noise, binding) =
                noise_initiator_handshake_bound(&self.client_sk, relay_pk, &mut send, &mut recv)
                    .await?;
            Ok((conn, send, recv, noise, binding))
        })
        .await
        .map_err(|_| MailboxClientError::TimedOut)?
    }

    async fn exchange(
        &self,
        noise: &mut TransportState,
        send: &mut SendStream,
        recv: &mut RecvStream,
        request: &[u8],
        deadline: tokio::time::Instant,
    ) -> Result<MailboxResponse, MailboxClientError> {
        let written_by = deadline.min(tokio::time::Instant::now() + self.reply_timeout);
        tokio::time::timeout_at(written_by, write_noise_blob(noise, send, request))
            .await
            .map_err(|_| MailboxClientError::TimedOut)??;
        let bounds = ReadBounds {
            idle: self.reply_timeout,
            deadline,
        };
        let reply = read_noise_blob_bounded(noise, recv, MAX_MAILBOX_FRAME, bounds)
            .await
            .map_err(|e| match e {
                TransportError::Stalled => MailboxClientError::TimedOut,
                e => MailboxClientError::Transport(e),
            })?;
        Ok(MailboxResponse::from_bytes(&reply)?)
    }

    pub async fn deposit(
        &self,
        relay_addr: SocketAddr,
        relay_pk: &[u8; 32],
        mailbox_id: MailboxId,
        sealed: Vec<u8>,
        ttl_secs: u64,
    ) -> Result<(), MailboxClientError> {
        let (conn, mut send, mut recv, mut noise, _binding) =
            self.open(relay_addr, relay_pk).await?;
        let req = MailboxRequest::Deposit {
            id: mailbox_id,
            sealed,
            ttl_secs,
        }
        .to_bytes()?;
        let deadline = tokio::time::Instant::now() + self.reply_timeout;
        let resp = self
            .exchange(&mut noise, &mut send, &mut recv, &req, deadline)
            .await;
        send.finish().ok();
        conn.close(0u32.into(), b"done");
        match resp? {
            MailboxResponse::Ack => Ok(()),
            MailboxResponse::Error(e) => Err(MailboxClientError::Wire(e)),
            MailboxResponse::Delivery { .. } => Err(MailboxClientError::Unexpected),
        }
    }

    pub async fn fetch_all(
        &self,
        relay_addr: SocketAddr,
        relay_pk: &[u8; 32],
        mailbox_id: MailboxId,
        identity_sk: &[u8; 32],
    ) -> Result<Vec<Vec<u8>>, MailboxClientError> {
        let mut all: Vec<Vec<u8>> = Vec::new();
        self.fetch_each(relay_addr, relay_pk, mailbox_id, identity_sk, |batch| {
            all.extend(batch);
            true
        })
        .await?;
        Ok(all)
    }

    pub async fn fetch_each(
        &self,
        relay_addr: SocketAddr,
        relay_pk: &[u8; 32],
        mailbox_id: MailboxId,
        identity_sk: &[u8; 32],
        mut on_batch: impl FnMut(Vec<Vec<u8>>) -> bool,
    ) -> Result<(), MailboxClientError> {
        let (conn, mut send, mut recv, mut noise, binding) =
            self.open(relay_addr, relay_pk).await?;
        let auth = fetch_auth_for(identity_sk, relay_pk, &binding, &mailbox_id);
        let req = MailboxRequest::Fetch {
            id: mailbox_id,
            auth: Some(auth),
        }
        .to_bytes()?;
        let mut rounds = 0usize;
        let mut total_bytes = 0usize;
        let result = loop {
            rounds += 1;
            if rounds > MAX_FETCH_ROUNDS {
                tracing::warn!(
                    rounds,
                    "mailbox host never signalled completion — aborting fetch"
                );
                break Err(MailboxClientError::Unexpected);
            }

            let deadline = tokio::time::Instant::now() + self.round_limit;
            let resp = match self
                .exchange(&mut noise, &mut send, &mut recv, &req, deadline)
                .await
            {
                Ok(resp) => resp,
                Err(e) => break Err(e),
            };
            match resp {
                MailboxResponse::Delivery { sealed, more } => {
                    if more && sealed.is_empty() {
                        tracing::warn!("mailbox host claimed more messages but sent none");
                        break Err(MailboxClientError::Unexpected);
                    }
                    total_bytes =
                        total_bytes.saturating_add(sealed.iter().map(|s| s.len()).sum::<usize>());
                    let go_on = on_batch(sealed);
                    if total_bytes > MAX_FETCH_TOTAL_BYTES {
                        tracing::warn!(total_bytes, "mailbox fetch exceeded its byte budget");
                        break Err(MailboxClientError::Unexpected);
                    }
                    if !more {
                        break Ok(());
                    }
                    if !go_on {
                        break Err(MailboxClientError::Stopped);
                    }
                }
                MailboxResponse::Error(e) => break Err(MailboxClientError::Wire(e)),
                MailboxResponse::Ack => break Err(MailboxClientError::Unexpected),
            }
        };
        send.finish().ok();
        conn.close(0u32.into(), b"done");
        result
    }
}

#[must_use]
pub fn fetch_auth_for(
    identity_sk: &[u8; 32],
    relay_pk: &[u8; 32],
    binding: &[u8],
    mailbox_id: &MailboxId,
) -> FetchAuth {
    let secret = x25519_dalek::StaticSecret::from(*identity_sk);
    let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(*relay_pk));
    FetchAuth {
        pk: x25519_dalek::PublicKey::from(&secret).to_bytes(),
        tag: fetch_auth_tag(shared.as_bytes(), binding, mailbox_id),
    }
}

const MAX_FETCH_ROUNDS: usize = 64;
const MAX_FETCH_TOTAL_BYTES: usize = 96 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum MailboxClientError {
    #[error("transport: {0}")]
    Transport(#[from] TransportError),
    #[error("mailbox refused: {0:?}")]
    Wire(MailboxWireError),
    #[error("unexpected mailbox response")]
    Unexpected,
    #[error("fetch stopped with more waiting on the host")]
    Stopped,
    #[error("the mailbox host did not answer in time")]
    TimedOut,
}

impl From<MailboxWireError> for MailboxClientError {
    fn from(e: MailboxWireError) -> Self {
        MailboxClientError::Wire(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    use crypto_gotham::mailbox::{mailbox_id_for, Mailbox, MailboxPolicy};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use tokio::sync::Mutex;
    use x25519_dalek::{PublicKey, StaticSecret};

    use crate::process::Relay;
    use crate::transport::{build_server_endpoint, read_noise_blob, serve_endpoint_with_mailbox};

    fn clamped_sk(rng: &mut ChaCha20Rng) -> [u8; 32] {
        let mut sk = [0u8; 32];
        rng.fill_bytes(&mut sk);
        sk[0] &= 248;
        sk[31] &= 127;
        sk[31] |= 64;
        sk
    }

    fn envelope(tag: &[u8]) -> Vec<u8> {
        let mut sealed = tag.to_vec();
        sealed.resize(crypto_gotham::sealed::MIN_ENVELOPE_LEN, 0);
        sealed
    }

    async fn spawn_mailbox_relay(
        sk: [u8; 32],
        policy: MailboxPolicy,
    ) -> (SocketAddr, [u8; 32], Arc<Mutex<Mailbox>>) {
        crate::init_crypto();
        let endpoint = build_server_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = endpoint.local_addr().unwrap();
        let pk = PublicKey::from(&StaticSecret::from(sk)).to_bytes();
        let store = Arc::new(Mutex::new(Mailbox::new(policy)));
        let relay = Relay::new(sk, 1024, Duration::from_secs(60), 0);
        let store_for_task = Arc::clone(&store);
        tokio::spawn(async move {
            let _ = serve_endpoint_with_mailbox(
                endpoint,
                crate::StaticKey::new(&sk),
                relay,
                None,
                Some(store_for_task),
            )
            .await;
        });
        (addr, pk, store)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn deposit_then_fetch_round_trips_over_quic() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x0A11_B0B0);
        let relay_sk = clamped_sk(&mut rng);
        let (addr, relay_pk, _store) =
            spawn_mailbox_relay(relay_sk, MailboxPolicy::default()).await;

        let recipient_pk = clamped_sk(&mut rng);
        let recipient_pub = PublicKey::from(&StaticSecret::from(recipient_pk)).to_bytes();
        let mbid = mailbox_id_for(&recipient_pub);

        let client = MailboxClient::new(&mut rng).unwrap();

        client
            .deposit(addr, &relay_pk, mbid, envelope(b"sealed-one"), 3600)
            .await
            .expect("deposit 1");
        client
            .deposit(addr, &relay_pk, mbid, envelope(b"sealed-two"), 3600)
            .await
            .expect("deposit 2");

        let got = client
            .fetch_all(addr, &relay_pk, mbid, &recipient_pk)
            .await
            .expect("fetch");
        assert_eq!(got, vec![envelope(b"sealed-one"), envelope(b"sealed-two")]);
        let again = client
            .fetch_all(addr, &relay_pk, mbid, &recipient_pk)
            .await
            .expect("fetch 2");
        assert!(again.is_empty(), "fetch drains the mailbox");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn fetch_all_loops_over_batches() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xB00C);
        let relay_sk = clamped_sk(&mut rng);
        let (addr, relay_pk, _store) =
            spawn_mailbox_relay(relay_sk, MailboxPolicy::default()).await;
        let owner_sk = clamped_sk(&mut rng);
        let owner_pk = PublicKey::from(&StaticSecret::from(owner_sk)).to_bytes();
        let mbid = mailbox_id_for(&owner_pk);
        let client = MailboxClient::new(&mut rng).unwrap();
        for i in 0..40u8 {
            client
                .deposit(addr, &relay_pk, mbid, vec![i; 100], 3600)
                .await
                .expect("deposit");
        }
        let got = client
            .fetch_all(addr, &relay_pk, mbid, &owner_sk)
            .await
            .expect("fetch");
        assert_eq!(got.len(), 40);
        assert_eq!(got[0], vec![0u8; 100]);
        assert_eq!(got[39], vec![39u8; 100]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sealed_envelope_survives_deposit_and_fetch_for_offline_peer() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x005E_A1ED);
        let relay_sk = clamped_sk(&mut rng);
        let (addr, relay_pk, _s) = spawn_mailbox_relay(relay_sk, MailboxPolicy::default()).await;

        let recipient_sk = clamped_sk(&mut rng);
        let recipient_pk = PublicKey::from(&StaticSecret::from(recipient_sk)).to_bytes();
        let sender_pk = clamped_sk(&mut rng);

        let body = b"offline message body (a ratchet ciphertext in production)";
        let sealed =
            crypto_gotham::sealed::seal(&mut rng, &recipient_pk, &sender_pk, body).unwrap();
        let mbid = mailbox_id_for(&recipient_pk);

        let client = MailboxClient::new(&mut rng).unwrap();
        client
            .deposit(addr, &relay_pk, mbid, sealed, 0)
            .await
            .expect("deposit while recipient offline");

        let got = client
            .fetch_all(addr, &relay_pk, mbid, &recipient_sk)
            .await
            .expect("fetch");
        assert_eq!(got.len(), 1);
        let (unsealed_sender, unsealed_body) =
            crypto_gotham::sealed::unseal(&recipient_sk, &got[0]).expect("unseal");
        assert_eq!(unsealed_sender, sender_pk, "sender identity recovered");
        assert_eq!(unsealed_body, body, "body recovered intact");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mixnet_deposit_lands_in_mailbox_then_fetches_back() {
        use crate::process::Relay;
        use crate::transport::{make_mailbox_deposit_handler, serve_endpoint};
        use crate::GothamClient;
        use crypto_gotham::directory::{RelayDescriptor, RelayTier};
        use crypto_gotham::mailbox::MailboxRequest;
        use std::net::SocketAddr;

        crate::init_crypto();
        let mut rng = ChaCha20Rng::seed_from_u64(0x0DE9_051D);

        let descriptor = |sk: [u8; 32], addr: SocketAddr, tier, op: &str, mailbox| {
            let pk = PublicKey::from(&StaticSecret::from(sk)).to_bytes();
            RelayDescriptor {
                id_pubkey_hex: hex::encode(pk),
                kem_pubkey_hex: hex::encode(pk),
                addr: addr.to_string(),
                tier,
                country: Some("FR".into()),
                asn: None,
                operator: Some(op.into()),
                uptime_pct: Some(100.0),
                mailbox,
                rendezvous: None,
                rendezvous_capable: false,
            }
        };

        let sk_entry = clamped_sk(&mut rng);
        let sk_mix = clamped_sk(&mut rng);
        let entry_ep = build_server_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let entry_addr = entry_ep.local_addr().unwrap();
        let mix_ep = build_server_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let mix_addr = mix_ep.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve_endpoint(
                entry_ep,
                crate::StaticKey::new(&sk_entry),
                Relay::new(sk_entry, 1024, Duration::from_secs(60), 0),
                None,
            )
            .await;
        });
        tokio::spawn(async move {
            let _ = serve_endpoint(
                mix_ep,
                crate::StaticKey::new(&sk_mix),
                Relay::new(sk_mix, 1024, Duration::from_secs(60), 0),
                None,
            )
            .await;
        });

        let sk_host = clamped_sk(&mut rng);
        let host_pk = PublicKey::from(&StaticSecret::from(sk_host)).to_bytes();
        let host_ep = build_server_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let host_addr = host_ep.local_addr().unwrap();
        let store = Arc::new(Mutex::new(Mailbox::with_defaults()));
        let delivery = make_mailbox_deposit_handler(sk_host, Arc::clone(&store));
        let store_for_serve = Arc::clone(&store);
        tokio::spawn(async move {
            let _ = crate::transport::serve_endpoint_with_services(
                host_ep,
                crate::StaticKey::new(&sk_host),
                Relay::new(sk_host, 1024, Duration::from_secs(60), 0),
                Some(delivery),
                Some(store_for_serve),
                None,
                None,
            )
            .await;
        });

        let recipient_sk = clamped_sk(&mut rng);
        let recipient_pub = PublicKey::from(&StaticSecret::from(recipient_sk)).to_bytes();
        let sender_pk = clamped_sk(&mut rng);

        let relays = vec![
            descriptor(sk_entry, entry_addr, RelayTier::Entry, "op-A", false),
            descriptor(sk_mix, mix_addr, RelayTier::Mix, "op-B", false),
            descriptor(sk_host, host_addr, RelayTier::Exit, "op-C", true),
        ];
        let host_desc = relays[2].clone();

        let inner =
            crypto_gotham::sealed::seal(&mut rng, &recipient_pub, &sender_pk, b"offline hi")
                .unwrap();
        let mbid = mailbox_id_for(&recipient_pub);
        let req = MailboxRequest::Deposit {
            id: mbid,
            sealed: inner,
            ttl_secs: 0,
        }
        .to_bytes()
        .unwrap();

        let gclient = GothamClient::new(&mut rng).unwrap();
        gclient
            .send_sealed_to_exit(&mut rng, &relays, 3, &host_desc, &sender_pk, &req)
            .await
            .expect("mixnet deposit send");

        let fetcher = MailboxClient::new(&mut rng).unwrap();
        let mut got = Vec::new();
        for _ in 0..30 {
            got = fetcher
                .fetch_all(host_addr, &host_pk, mbid, &recipient_sk)
                .await
                .unwrap();
            if !got.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(
            got.len(),
            1,
            "the mixnet-deposited message must be in the mailbox"
        );
        let (unsealed_sender, body) =
            crypto_gotham::sealed::unseal(&recipient_sk, &got[0]).unwrap();
        assert_eq!(unsealed_sender, sender_pk);
        assert_eq!(body, b"offline hi");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn oversize_deposit_is_refused_with_wire_error() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x0F5E);
        let relay_sk = clamped_sk(&mut rng);
        let policy = MailboxPolicy {
            max_msg_bytes: 16,
            ..MailboxPolicy::default()
        };
        let (addr, relay_pk, _store) = spawn_mailbox_relay(relay_sk, policy).await;
        let client = MailboxClient::new(&mut rng).unwrap();
        let err = client
            .deposit(
                addr,
                &relay_pk,
                mailbox_id_for(&[1u8; 32]),
                vec![0u8; 17],
                60,
            )
            .await
            .expect_err("oversize must be refused");
        assert!(matches!(
            err,
            MailboxClientError::Wire(MailboxWireError::TooLarge)
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_public_key_alone_cannot_drain_someone_elses_mailbox() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xDEAD_BEEF);
        let relay_sk = clamped_sk(&mut rng);
        let (addr, relay_pk, _store) =
            spawn_mailbox_relay(relay_sk, MailboxPolicy::default()).await;

        let victim_sk = clamped_sk(&mut rng);
        let victim_pk = PublicKey::from(&StaticSecret::from(victim_sk)).to_bytes();
        let mbid = mailbox_id_for(&victim_pk);

        let client = MailboxClient::new(&mut rng).unwrap();
        client
            .deposit(addr, &relay_pk, mbid, envelope(b"do-not-lose-me"), 3600)
            .await
            .expect("deposit");

        let attacker_sk = clamped_sk(&mut rng);
        assert_eq!(
            mailbox_id_for(&victim_pk),
            mbid,
            "the attacker really can address the victim's mailbox"
        );
        let err = client
            .fetch_all(addr, &relay_pk, mbid, &attacker_sk)
            .await
            .expect_err("a fetch without the recipient's secret must be refused");
        assert!(
            matches!(
                err,
                MailboxClientError::Wire(MailboxWireError::Unauthorized)
            ),
            "expected Unauthorized, got {err:?}"
        );

        let got = client
            .fetch_all(addr, &relay_pk, mbid, &victim_sk)
            .await
            .expect("the rightful owner still fetches");
        assert_eq!(
            got,
            vec![envelope(b"do-not-lose-me")],
            "the refused fetch must not have consumed anything"
        );
    }

    #[test]
    fn the_fetch_proof_is_the_one_the_raw_x25519_arithmetic_gives() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xFE7C_4A07);
        let identity_sk = clamped_sk(&mut rng);
        let relay_pk = PublicKey::from(&StaticSecret::from(clamped_sk(&mut rng))).to_bytes();
        let mbid = mailbox_id_for(&PublicKey::from(&StaticSecret::from(identity_sk)).to_bytes());
        let binding = b"one noise session";

        let auth = fetch_auth_for(&identity_sk, &relay_pk, binding, &mbid);

        let shared = x25519_dalek::x25519(identity_sk, relay_pk);
        assert_eq!(
            auth.pk,
            x25519_dalek::x25519(identity_sk, x25519_dalek::X25519_BASEPOINT_BYTES)
        );
        assert_eq!(auth.tag, fetch_auth_tag(&shared, binding, &mbid));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_captured_proof_cannot_be_replayed_on_another_connection() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x5EA1_5EA1);
        let relay_sk = clamped_sk(&mut rng);
        let (addr, relay_pk, store) = spawn_mailbox_relay(relay_sk, MailboxPolicy::default()).await;

        let victim_sk = clamped_sk(&mut rng);
        let victim_pk = PublicKey::from(&StaticSecret::from(victim_sk)).to_bytes();
        let mbid = mailbox_id_for(&victim_pk);

        let client = MailboxClient::new(&mut rng).unwrap();
        client
            .deposit(addr, &relay_pk, mbid, envelope(b"still-here"), 3600)
            .await
            .expect("deposit");

        let stale = fetch_auth_for(&victim_sk, &relay_pk, b"some other session", &mbid);
        let (conn, mut send, mut recv, mut noise, _binding) =
            client.open(addr, &relay_pk).await.expect("open");
        let req = MailboxRequest::Fetch {
            id: mbid,
            auth: Some(stale),
        };
        write_noise_blob(&mut noise, &mut send, &req.to_bytes().unwrap())
            .await
            .unwrap();
        let resp =
            MailboxResponse::from_bytes(&read_noise_blob(&mut noise, &mut recv).await.unwrap())
                .unwrap();
        conn.close(0u32.into(), b"done");
        assert_eq!(
            resp,
            MailboxResponse::Error(MailboxWireError::Unauthorized),
            "a proof bound to another session must not be accepted"
        );
        assert_eq!(
            store.lock().await.total(),
            1,
            "the replayed fetch must not have drained anything"
        );
    }

    async fn serve_rounds_then_drop(
        relay_sk: [u8; 32],
        store: Arc<Mutex<Mailbox>>,
        mbid: MailboxId,
        budget: usize,
        rounds: usize,
    ) -> SocketAddr {
        crate::init_crypto();
        let endpoint = build_server_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = endpoint.local_addr().unwrap();
        tokio::spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let (mut noise, _binding) =
                crate::transport::noise_responder_handshake_bound(&relay_sk, &mut send, &mut recv)
                    .await
                    .unwrap();
            for _ in 0..rounds {
                let _req = read_noise_blob(&mut noise, &mut recv).await.unwrap();
                let (sealed, more) = store.lock().await.fetch_batch(&mbid, 0, budget);
                let resp = MailboxResponse::Delivery { sealed, more }
                    .to_bytes()
                    .unwrap();
                write_noise_blob(&mut noise, &mut send, &resp)
                    .await
                    .unwrap();
            }
            let _next = read_noise_blob(&mut noise, &mut recv).await;
            conn.close(0u32.into(), b"link lost");
            tokio::time::sleep(Duration::from_millis(300)).await;
        });
        addr
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_fetch_cut_mid_drain_keeps_what_was_handed_over() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x00C0_FFEE);
        let relay_sk = clamped_sk(&mut rng);
        let relay_pk = PublicKey::from(&StaticSecret::from(relay_sk)).to_bytes();
        let recipient_sk = clamped_sk(&mut rng);
        let recipient_pub = PublicKey::from(&StaticSecret::from(recipient_sk)).to_bytes();
        let mbid = mailbox_id_for(&recipient_pub);
        let store = Arc::new(Mutex::new(Mailbox::new(MailboxPolicy::default())));
        for i in 0..4u8 {
            store
                .lock()
                .await
                .deposit(mbid, vec![i; 100], 0, 3600)
                .unwrap();
        }
        let addr = serve_rounds_then_drop(relay_sk, Arc::clone(&store), mbid, 250, 1).await;

        let client = MailboxClient::new(&mut rng).unwrap();
        let mut got: Vec<Vec<u8>> = Vec::new();
        let result = tokio::time::timeout(
            Duration::from_secs(20),
            client.fetch_each(addr, &relay_pk, mbid, &recipient_sk, |batch| {
                got.extend(batch);
                true
            }),
        )
        .await
        .expect("the fetch ends");
        assert!(result.is_err(), "the address was not drained: {result:?}");
        assert_eq!(
            got,
            vec![vec![0u8; 100], vec![1u8; 100]],
            "what the host handed over reached the caller"
        );
        assert_eq!(
            store.lock().await.pending(&mbid, 0),
            2,
            "and the rest is still on the host"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_host_that_never_answers_times_out() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x057A_11ED);
        let relay_sk = clamped_sk(&mut rng);
        let relay_pk = PublicKey::from(&StaticSecret::from(relay_sk)).to_bytes();
        crate::init_crypto();
        let endpoint = build_server_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = endpoint.local_addr().unwrap();
        tokio::spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let (mut noise, _) =
                crate::transport::noise_responder_handshake_bound(&relay_sk, &mut send, &mut recv)
                    .await
                    .unwrap();
            let _req = read_noise_blob(&mut noise, &mut recv).await.unwrap();
            tokio::time::sleep(Duration::from_secs(120)).await;
            drop(conn);
        });

        let owner_sk = clamped_sk(&mut rng);
        let owner_pk = PublicKey::from(&StaticSecret::from(owner_sk)).to_bytes();
        let client = MailboxClient::new(&mut rng)
            .unwrap()
            .with_reply_timeout(Duration::from_millis(500));
        let started = std::time::Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(20),
            client.fetch_each(
                addr,
                &relay_pk,
                mailbox_id_for(&owner_pk),
                &owner_sk,
                |_| panic!("nothing was handed over"),
            ),
        )
        .await
        .expect("the fetch gives up on its own");
        assert!(
            matches!(result, Err(MailboxClientError::TimedOut)),
            "{result:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    async fn serve_one_round_slowly(
        relay_sk: [u8; 32],
        store: Arc<Mutex<Mailbox>>,
        mbid: MailboxId,
        chunk: usize,
        pause: Duration,
        stall_after: Option<usize>,
    ) -> SocketAddr {
        crate::init_crypto();
        let endpoint = build_server_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = endpoint.local_addr().unwrap();
        tokio::spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let (mut noise, _binding) =
                crate::transport::noise_responder_handshake_bound(&relay_sk, &mut send, &mut recv)
                    .await
                    .unwrap();
            let _req = read_noise_blob(&mut noise, &mut recv).await.unwrap();
            let (sealed, more) = store.lock().await.fetch_batch(&mbid, 0, 1024 * 1024);
            let resp = MailboxResponse::Delivery { sealed, more }
                .to_bytes()
                .unwrap();
            let header = (resp.len() as u32).to_be_bytes();
            let messages = std::iter::once(&header[..]).chain(resp.chunks(chunk));
            for (i, message) in messages.enumerate() {
                if stall_after == Some(i) {
                    tokio::time::sleep(Duration::from_secs(120)).await;
                }
                let sent =
                    crate::transport::write_one_noise_msg(&mut noise, &mut send, message).await;
                if sent.is_err() {
                    return;
                }
                tokio::time::sleep(pause).await;
            }
            let _next = read_noise_blob(&mut noise, &mut recv).await;
        });
        addr
    }

    async fn mailbox_holding(
        rng: &mut ChaCha20Rng,
        count: usize,
        size: usize,
    ) -> ([u8; 32], MailboxId, Arc<Mutex<Mailbox>>) {
        let owner_sk = clamped_sk(rng);
        let owner_pk = PublicKey::from(&StaticSecret::from(owner_sk)).to_bytes();
        let mbid = mailbox_id_for(&owner_pk);
        let store = Arc::new(Mutex::new(Mailbox::new(MailboxPolicy::default())));
        for i in 0..count {
            store
                .lock()
                .await
                .deposit(mbid, vec![i as u8; size], 0, 3600)
                .unwrap();
        }
        (owner_sk, mbid, store)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_slow_host_that_keeps_sending_is_waited_for() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x5101_57E4);
        let relay_sk = clamped_sk(&mut rng);
        let relay_pk = PublicKey::from(&StaticSecret::from(relay_sk)).to_bytes();
        let (owner_sk, mbid, store) = mailbox_holding(&mut rng, 40, 1600).await;
        let pause = Duration::from_millis(450);
        let addr =
            serve_one_round_slowly(relay_sk, Arc::clone(&store), mbid, 4096, pause, None).await;

        let reply_timeout = Duration::from_millis(2000);
        let client = MailboxClient::new(&mut rng)
            .unwrap()
            .with_reply_timeout(reply_timeout);
        let mut got: Vec<Vec<u8>> = Vec::new();
        let started = std::time::Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(30),
            client.fetch_each(addr, &relay_pk, mbid, &owner_sk, |batch| {
                got.extend(batch);
                true
            }),
        )
        .await
        .expect("the fetch ends");
        assert!(result.is_ok(), "{result:?}");
        assert!(
            started.elapsed() > reply_timeout * 3,
            "the reply took several reply timeouts: {:?}",
            started.elapsed()
        );
        assert_eq!(got.len(), 40, "the whole round arrived");
        assert_eq!(got[39], vec![39u8; 1600]);
        assert_eq!(store.lock().await.pending(&mbid, 0), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_reply_that_stops_part_way_times_out() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x57A1_1ED0);
        let relay_sk = clamped_sk(&mut rng);
        let relay_pk = PublicKey::from(&StaticSecret::from(relay_sk)).to_bytes();
        let (owner_sk, mbid, store) = mailbox_holding(&mut rng, 40, 1600).await;
        let addr = serve_one_round_slowly(
            relay_sk,
            Arc::clone(&store),
            mbid,
            4096,
            Duration::from_millis(100),
            Some(8),
        )
        .await;

        let client = MailboxClient::new(&mut rng)
            .unwrap()
            .with_reply_timeout(Duration::from_millis(500));
        let started = std::time::Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(20),
            client.fetch_each(addr, &relay_pk, mbid, &owner_sk, |_| {
                panic!("the round never came in whole")
            }),
        )
        .await
        .expect("the fetch gives up on its own");
        assert!(
            matches!(result, Err(MailboxClientError::TimedOut)),
            "{result:?}"
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed > Duration::from_millis(1200) && elapsed < Duration::from_secs(5),
            "eight pieces 100 ms apart, then one reply timeout: {elapsed:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_host_that_trickles_is_cut_at_the_round_limit() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x7121_C1E0);
        let relay_sk = clamped_sk(&mut rng);
        let relay_pk = PublicKey::from(&StaticSecret::from(relay_sk)).to_bytes();
        let (owner_sk, mbid, store) = mailbox_holding(&mut rng, 40, 1600).await;
        let addr = serve_one_round_slowly(
            relay_sk,
            Arc::clone(&store),
            mbid,
            100,
            Duration::from_millis(100),
            None,
        )
        .await;

        let client = MailboxClient::new(&mut rng)
            .unwrap()
            .with_reply_timeout(Duration::from_millis(2000))
            .with_round_limit(Duration::from_millis(5000));
        let started = std::time::Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(20),
            client.fetch_each(addr, &relay_pk, mbid, &owner_sk, |_| {
                panic!("the round never came in whole")
            }),
        )
        .await
        .expect("the fetch gives up on its own");
        assert!(
            matches!(result, Err(MailboxClientError::TimedOut)),
            "{result:?}"
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed > Duration::from_millis(4900) && elapsed < Duration::from_secs(9),
            "one round limit: {elapsed:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_trickled_acknowledgement_times_out() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xAC4_7121);
        let relay_sk = clamped_sk(&mut rng);
        let relay_pk = PublicKey::from(&StaticSecret::from(relay_sk)).to_bytes();
        crate::init_crypto();
        let endpoint = build_server_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = endpoint.local_addr().unwrap();
        let (wire_len_tx, wire_len_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let (mut noise, _binding) =
                crate::transport::noise_responder_handshake_bound(&relay_sk, &mut send, &mut recv)
                    .await
                    .unwrap();
            let _req = read_noise_blob(&mut noise, &mut recv).await.unwrap();
            let ack = MailboxResponse::Ack.to_bytes().unwrap();
            let header = (ack.len() as u32).to_be_bytes();
            let mut wire = Vec::new();
            for message in [&header[..], &ack[..]] {
                let mut ct = vec![0u8; message.len() + 16];
                let n = noise.write_message(message, &mut ct).unwrap();
                wire.extend_from_slice(&(n as u16).to_be_bytes());
                wire.extend_from_slice(&ct[..n]);
            }
            let _ = wire_len_tx.send(wire.len());
            for byte in wire {
                if send.write_all(&[byte]).await.is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
            let _next = read_noise_blob(&mut noise, &mut recv).await;
        });

        let reply_timeout = Duration::from_millis(500);
        let client = MailboxClient::new(&mut rng)
            .unwrap()
            .with_reply_timeout(reply_timeout);
        let started = std::time::Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(20),
            client.deposit(
                addr,
                &relay_pk,
                mailbox_id_for(&[7u8; 32]),
                b"sealed".to_vec(),
                60,
            ),
        )
        .await
        .expect("the deposit ends on its own");
        let elapsed = started.elapsed();
        assert_eq!(
            wire_len_rx.await.unwrap(),
            44,
            "an acknowledgement is 44 bytes on the wire"
        );
        assert!(
            matches!(result, Err(MailboxClientError::TimedOut)),
            "{result:?}"
        );
        assert!(
            elapsed < reply_timeout * 2 + Duration::from_millis(250),
            "the opening, then one reply timeout: {elapsed:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn stopping_a_fetch_leaves_the_rest_on_the_host() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x5709);
        let relay_sk = clamped_sk(&mut rng);
        let (addr, relay_pk, store) = spawn_mailbox_relay(relay_sk, MailboxPolicy::default()).await;
        let owner_sk = clamped_sk(&mut rng);
        let owner_pk = PublicKey::from(&StaticSecret::from(owner_sk)).to_bytes();
        let mbid = mailbox_id_for(&owner_pk);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        for i in 0..70u8 {
            store
                .lock()
                .await
                .deposit(mbid, vec![i; 16 * 1024], now, 3600)
                .unwrap();
        }
        let client = MailboxClient::new(&mut rng).unwrap();
        let mut rounds = 0;
        let mut got = 0;
        let result = client
            .fetch_each(addr, &relay_pk, mbid, &owner_sk, |batch| {
                rounds += 1;
                got += batch.len();
                false
            })
            .await;
        assert!(
            matches!(result, Err(MailboxClientError::Stopped)),
            "{result:?}"
        );
        assert_eq!(rounds, 1);
        assert_eq!(got + store.lock().await.pending(&mbid, now), 70);
        assert!(got > 0 && got < 70);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn one_address_is_held_to_its_share_of_a_mailbox_host() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x5A7E_F100);
        let relay_sk = clamped_sk(&mut rng);
        let policy = MailboxPolicy {
            max_entries_per_source: 2,
            ..MailboxPolicy::default()
        };
        let (addr, relay_pk, store) = spawn_mailbox_relay(relay_sk, policy).await;
        let client = MailboxClient::new(&mut rng).unwrap();
        for n in 0..2u8 {
            client
                .deposit(
                    addr,
                    &relay_pk,
                    mailbox_id_for(&[n; 32]),
                    vec![n; 120],
                    3600,
                )
                .await
                .expect("within the share of one address");
        }
        let refused = client
            .deposit(
                addr,
                &relay_pk,
                mailbox_id_for(&[9u8; 32]),
                vec![9; 120],
                3600,
            )
            .await
            .expect_err("one address cannot keep filling the host");
        assert!(matches!(
            refused,
            MailboxClientError::Wire(MailboxWireError::StoreFull)
        ));
        assert_eq!(store.lock().await.mailbox_count(), 2);
    }
}
