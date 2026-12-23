// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
// Copyright (C) 2026 0x9Angel.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use crypto_gotham::mailbox::{
    delivery_entry_len, Depositor, Mailbox, MailboxRequest, MailboxResponse, MailboxWireError,
    DELIVERY_FRAMING_LEN, MAX_MAILBOX_FRAME,
};
use crypto_gotham::PACKET_SIZE;
use crypto_gotham_directory::{AuthoritySet, Roster};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Endpoint, RecvStream, SendStream, ServerConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use snow::TransportState;
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

use crate::limits::{ConnectionTable, ServeLimits, Timeouts};
use crate::pool::next_hops::NextHops;
use crate::pool::ConnectionPool;
use crate::process::{DropReason, ProcessOutcome, Relay};
use crate::static_key::StaticKey;

pub type DeliveryHandler = Arc<dyn Fn(Option<IpAddr>, Vec<u8>) + Send + Sync>;

pub fn make_unsealing_delivery_handler<F>(recipient_sk: [u8; 32], inner: F) -> DeliveryHandler
where
    F: Fn([u8; 32], Vec<u8>) + Send + Sync + 'static,
{
    make_unsealing_delivery_handler_from(recipient_sk, move |_hop, sender_pk, body| {
        inner(sender_pk, body);
    })
}

pub fn make_unsealing_delivery_handler_from<F>(recipient_sk: [u8; 32], inner: F) -> DeliveryHandler
where
    F: Fn(Option<IpAddr>, [u8; 32], Vec<u8>) + Send + Sync + 'static,
{
    Arc::new(move |hop: Option<IpAddr>, payload: Vec<u8>| {
        if payload.len() < 4 {
            debug!("framed payload shorter than length prefix");
            return;
        }
        let len_bytes: [u8; 4] = match payload[..4].try_into() {
            Ok(arr) => arr,
            Err(_) => return,
        };
        let env_len = u32::from_be_bytes(len_bytes) as usize;
        if 4 + env_len > payload.len() {
            debug!("framed envelope length exceeds payload region");
            return;
        }
        let envelope = &payload[4..4 + env_len];

        match crypto_gotham::sealed::unseal(&recipient_sk, envelope) {
            Ok((sender_pk, body)) => inner(hop, sender_pk, body),
            Err(_) => {
                debug!("sealed-sender unseal failed — dropping");
            }
        }
    })
}

fn through_the_mixnet(next_hops: &NextHops, hop: Option<std::net::IpAddr>) -> Depositor {
    match hop {
        Some(ip) if !next_hops.knows(ip) => Depositor::Stranger(ip),
        hop => Depositor::Mixnet(hop),
    }
}

pub fn make_mailbox_deposit_handler(
    host_sk: [u8; 32],
    mailbox: Arc<Mutex<Mailbox>>,
) -> DeliveryHandler {
    make_unsealing_delivery_handler_from(host_sk, move |hop, _sender_pk, body| {
        if let Ok(MailboxRequest::Deposit {
            id,
            sealed,
            ttl_secs,
        }) = MailboxRequest::from_bytes(&body)
        {
            let mailbox = Arc::clone(&mailbox);
            tokio::spawn(async move {
                let now = now_unix();
                let deposited = mailbox.lock().await.deposit_from(
                    Depositor::Mixnet(hop),
                    id,
                    sealed,
                    now,
                    ttl_secs,
                );
                if let Err(e) = deposited {
                    debug!(?e, "mixnet mailbox deposit refused");
                }
            });
        }
    })
}

pub fn make_mailbox_service_handler(
    host_sk: [u8; 32],
    mailbox: Arc<Mutex<Mailbox>>,
) -> Result<DeliveryHandler, TransportError> {
    make_mailbox_service_handler_with(host_sk, mailbox, false)
}

pub fn make_mailbox_service_handler_with(
    host_sk: [u8; 32],
    mailbox: Arc<Mutex<Mailbox>>,
    refuse_unstamped_surb_fetch: bool,
) -> Result<DeliveryHandler, TransportError> {
    make_mailbox_service_handler_within(
        host_sk,
        mailbox,
        refuse_unstamped_surb_fetch,
        Arc::default(),
    )
}

pub fn make_mailbox_service_handler_within(
    host_sk: [u8; 32],
    mailbox: Arc<Mutex<Mailbox>>,
    refuse_unstamped_surb_fetch: bool,
    next_hops: Arc<NextHops>,
) -> Result<DeliveryHandler, TransportError> {
    let reply_endpoint = build_client_endpoint()?;
    Ok(make_unsealing_delivery_handler_from(
        host_sk,
        move |hop, _sender_pk, body| match MailboxRequest::from_bytes(&body) {
            Ok(MailboxRequest::Deposit {
                id,
                sealed,
                ttl_secs,
            }) => {
                let mailbox = Arc::clone(&mailbox);
                let depositor = through_the_mixnet(&next_hops, hop);
                tokio::spawn(async move {
                    let now = now_unix();
                    let deposited = mailbox
                        .lock()
                        .await
                        .deposit_from(depositor, id, sealed, now, ttl_secs);
                    if let Err(e) = deposited {
                        debug!(?e, "mixnet mailbox deposit refused");
                    }
                });
            }
            Ok(MailboxRequest::FetchWithSurb {
                id,
                surb: surb_bytes,
                auth,
            }) => {
                let Some(auth) = auth else {
                    debug!("mixnet mailbox fetch: missing possession proof — refused");
                    return;
                };
                let shared = x25519_dalek::x25519(host_sk, auth.pk);
                let binding = crypto_gotham::mailbox::surb_fetch_binding(&surb_bytes);
                if !auth.verify(&shared, &binding, &id) {
                    debug!("mixnet mailbox fetch: bad possession proof — refused");
                    return;
                }
                let Some(surb) = crate::surb::Surb::from_bytes(&surb_bytes) else {
                    debug!("mixnet mailbox fetch: malformed surb");
                    return;
                };
                if !surb.can_carry_a_reply() {
                    debug!("mixnet mailbox fetch: reply block cannot carry a reply — refused");
                    return;
                }
                let stamp = surb.issued_minute();
                if stamp.is_none() && refuse_unstamped_surb_fetch {
                    debug!("mixnet mailbox fetch: reply block carries no issue stamp — refused");
                    return;
                }
                let (reply_hop, _) = surb.first_hop();
                let reply_hop = SocketAddr::V4(reply_hop);
                if next_hops.check_reply(reply_hop, hop).is_err() {
                    debug!("mixnet mailbox fetch: reply block names a refused next hop");
                    return;
                }
                let mailbox = Arc::clone(&mailbox);
                let endpoint = reply_endpoint.clone();
                let next_hops = Arc::clone(&next_hops);
                tokio::spawn(async move {
                    let now = now_unix();
                    let (lease, sealed, more) = {
                        let mut mb = mailbox.lock().await;
                        if let Some(issued_minute) = stamp {
                            if let Err(refusal) =
                                mb.admit_surb_fetch(&id, &binding, issued_minute, now)
                            {
                                debug!(?refusal, "mixnet mailbox fetch refused");
                                return;
                            }
                        }
                        mb.lease_batch(
                            &id,
                            now,
                            SURB_REPLY_BUDGET,
                            SURB_REPLY_HOLD_SECS,
                            delivery_entry_len,
                        )
                    };
                    let Some(lease) = lease else {
                        return;
                    };
                    if next_hops.admit_dial(reply_hop, hop).is_err() {
                        mailbox.lock().await.give_back(lease);
                        return;
                    }
                    let resp = MailboxResponse::Delivery { sealed, more };
                    let ship = match resp.to_bytes() {
                        Ok(bytes) => {
                            crate::surb::ship_surb_reply(&endpoint, &host_sk, &surb, &bytes).await
                        }
                        Err(_) => Err(crate::surb::SurbError::ReplyTooLarge),
                    };
                    if ship.is_ok() {
                        next_hops.handshaken(reply_hop, hop);
                    }
                    let mut mb = mailbox.lock().await;
                    match ship {
                        Ok(()) => mb.confirm(lease),
                        Err(e) => {
                            debug!(?e, "surb reply failed; the batch stays in the mailbox");
                            mb.give_back(lease);
                        }
                    }
                });
            }
            _ => {}
        },
    ))
}

const NOISE_PARAMS: &str = "Noise_XK_25519_ChaChaPoly_BLAKE2s";
const NOISE_IK_PARAMS: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
const NOISE_TAG_LEN: usize = 16;

pub const MIXNET_ALPN: &[u8] = b"gotham/1";
pub const MAILBOX_ALPN: &[u8] = b"gotham-mbx/1";

pub const GOSSIP_ALPN: &[u8] = b"gotham-dir/1";

pub const RENDEZVOUS_ALPN: &[u8] = b"gotham-rdv/1";

pub const RENDEZVOUS_QUERY_ALPN: &[u8] = b"gotham-rdvq/1";

pub const NEUTRAL_ALPN: &[u8] = b"h3";

pub const FORMER_SERVER_NAME: &str = "gotham-relay.local";

const CERTIFICATE_NAME: &str = "localhost";

const RENDEZVOUS_IDLE_TIMEOUT_MS: u32 = 60_000;

const SERVICE_BYTE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Label {
    #[default]
    Former,
    Neutral,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Service {
    Mixnet = 1,
    Mailbox = 2,
    Gossip = 3,
    Rendezvous = 4,
    RendezvousQuery = 5,
}

impl Service {
    #[must_use]
    pub fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Mixnet),
            2 => Some(Self::Mailbox),
            3 => Some(Self::Gossip),
            4 => Some(Self::Rendezvous),
            5 => Some(Self::RendezvousQuery),
            _ => None,
        }
    }

    fn from_former_alpn(alpn: Option<&[u8]>) -> Self {
        match alpn {
            Some(a) if a == MAILBOX_ALPN => Self::Mailbox,
            Some(a) if a == GOSSIP_ALPN => Self::Gossip,
            Some(a) if a == RENDEZVOUS_ALPN => Self::Rendezvous,
            Some(a) if a == RENDEZVOUS_QUERY_ALPN => Self::RendezvousQuery,
            _ => Self::Mixnet,
        }
    }
}

pub const MAX_GOSSIP_FRAME: usize = 4 * 1024 * 1024;

const NOISE_CHUNK: usize = 32 * 1024;

pub const FRAME_LEN: usize = PACKET_SIZE + NOISE_TAG_LEN;

const MAX_HANDSHAKE_MSG: usize = 1024;

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("quic connect: {0}")]
    Connect(#[from] quinn::ConnectError),
    #[error("quic connection: {0}")]
    Connection(#[from] quinn::ConnectionError),
    #[error("quic write: {0}")]
    Write(#[from] quinn::WriteError),
    #[error("quic read: {0}")]
    Read(#[from] quinn::ReadExactError),
    #[error("rustls: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("rcgen: {0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("noise: {0}")]
    Noise(#[from] snow::Error),
    #[error("malformed handshake message")]
    BadHandshake,
    #[error(
        "no response within {0:?} — nothing is reachable at that address. \
         Check that the UDP port is open in your provider's firewall \
         (cloud security list / security group), not only on the host itself."
    )]
    Unreachable(std::time::Duration),
    #[error("the peer stopped sending, or did not send it all in time")]
    Stalled,
    #[error("too many packets are already waiting for that peer")]
    Busy,
    #[error("the static key was wiped")]
    KeyWiped,
}

impl TransportError {
    pub fn kind(&self) -> String {
        match self {
            Self::Io(e) => format!("io: {}", e.kind()),
            Self::Connect(_) => "quic connect".into(),
            Self::Connection(_) => "quic connection".into(),
            Self::Write(_) => "quic write".into(),
            Self::Read(_) => "quic read".into(),
            Self::Rustls(_) => "rustls".into(),
            Self::Rcgen(_) => "rcgen".into(),
            Self::Noise(_) => "noise".into(),
            Self::BadHandshake => "malformed handshake message".into(),
            Self::Unreachable(_) => "unreachable".into(),
            Self::Stalled => "stalled".into(),
            Self::Busy => "busy".into(),
            Self::KeyWiped => "static key wiped".into(),
        }
    }
}

const CLOSE_BUSY: u32 = 2;
const CLOSE_IDLE: u32 = 3;
const CLOSE_NO_SERVICE: u32 = 4;

const SERVER_STREAM_WINDOW: u32 = 256 * 1024;
const SERVER_CONNECTION_WINDOW: u32 = 1024 * 1024;
const SERVER_SEND_WINDOW: u64 = 2 * 1024 * 1024;
const SEND_ONLY_STREAM_WINDOW: u32 = 64 * 1024;
const SEND_ONLY_CONNECTION_WINDOW: u32 = 128 * 1024;
const QUIC_IDLE_TIMEOUT_MS: u32 = 30_000;

pub const FORWARD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

pub(crate) fn server_transport() -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(quinn::VarInt::from_u32(1))
        .max_concurrent_uni_streams(quinn::VarInt::from_u32(0))
        .stream_receive_window(quinn::VarInt::from_u32(SERVER_STREAM_WINDOW))
        .receive_window(quinn::VarInt::from_u32(SERVER_CONNECTION_WINDOW))
        .send_window(SERVER_SEND_WINDOW)
        .max_idle_timeout(Some(quinn::VarInt::from_u32(QUIC_IDLE_TIMEOUT_MS).into()))
        .datagram_receive_buffer_size(None);
    transport
}

fn send_only_transport() -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(quinn::VarInt::from_u32(0))
        .max_concurrent_uni_streams(quinn::VarInt::from_u32(0))
        .stream_receive_window(quinn::VarInt::from_u32(SEND_ONLY_STREAM_WINDOW))
        .receive_window(quinn::VarInt::from_u32(SEND_ONLY_CONNECTION_WINDOW))
        .datagram_receive_buffer_size(None);
    transport
}

async fn within<T>(
    limit: std::time::Duration,
    work: impl std::future::Future<Output = Result<T, TransportError>>,
) -> Result<T, TransportError> {
    tokio::time::timeout(limit, work)
        .await
        .map_err(|_| TransportError::Stalled)?
}

pub fn make_self_signed_cert(
) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), TransportError> {
    let mut params = rcgen::CertificateParams::new(vec![CERTIFICATE_NAME.to_string()])?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    let key_pair = rcgen::KeyPair::generate()?;
    let cert = params.self_signed(&key_pair)?;
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der: PrivateKeyDer<'static> =
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    Ok((cert_der, key_der))
}

#[derive(Debug)]
struct SkipServerVerification;

impl ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
        ]
    }
}

pub fn build_server_endpoint(addr: SocketAddr) -> Result<Endpoint, TransportError> {
    build_server_endpoint_with(addr, server_transport())
}

pub(crate) fn build_server_endpoint_with(
    addr: SocketAddr,
    transport: quinn::TransportConfig,
) -> Result<Endpoint, TransportError> {
    Ok(Endpoint::server(server_config(transport)?, addr)?)
}

pub(crate) fn server_config(
    transport: quinn::TransportConfig,
) -> Result<ServerConfig, TransportError> {
    let (cert, key) = make_self_signed_cert()?;
    let mut server_crypto = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)?;
    server_crypto.alpn_protocols = vec![
        MIXNET_ALPN.to_vec(),
        MAILBOX_ALPN.to_vec(),
        GOSSIP_ALPN.to_vec(),
        RENDEZVOUS_ALPN.to_vec(),
        RENDEZVOUS_QUERY_ALPN.to_vec(),
        NEUTRAL_ALPN.to_vec(),
    ];
    let quic_server_config =
        QuicServerConfig::try_from(server_crypto).map_err(|_| TransportError::BadHandshake)?;
    let mut server_config = ServerConfig::with_crypto(Arc::new(quic_server_config));
    server_config.transport_config(Arc::new(transport));
    Ok(server_config)
}

fn client_config(
    alpn: &[u8],
    transport: Option<quinn::TransportConfig>,
) -> Result<ClientConfig, TransportError> {
    let mut client_crypto = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
        .with_no_client_auth();
    client_crypto.alpn_protocols = vec![alpn.to_vec()];
    let quic_client_config =
        QuicClientConfig::try_from(client_crypto).map_err(|_| TransportError::BadHandshake)?;
    let mut client_config = ClientConfig::new(Arc::new(quic_client_config));
    if let Some(transport) = transport {
        client_config.transport_config(Arc::new(transport));
    }
    Ok(client_config)
}

pub(crate) fn mixnet_client_config() -> Result<ClientConfig, TransportError> {
    client_config(MIXNET_ALPN, Some(send_only_transport()))
}

fn client_endpoint(config: ClientConfig) -> Result<Endpoint, TransportError> {
    let mut endpoint = Endpoint::client("0.0.0.0:0".parse().map_err(|_| {
        TransportError::Io(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "bad client bind addr",
        ))
    })?)?;
    endpoint.set_default_client_config(config);
    Ok(endpoint)
}

pub fn build_client_endpoint() -> Result<Endpoint, TransportError> {
    client_endpoint(mixnet_client_config()?)
}

pub fn build_mailbox_client_endpoint() -> Result<Endpoint, TransportError> {
    client_endpoint(client_config(MAILBOX_ALPN, None)?)
}

pub fn build_gossip_client_endpoint() -> Result<Endpoint, TransportError> {
    client_endpoint(client_config(GOSSIP_ALPN, None)?)
}

pub fn build_rendezvous_client_endpoint() -> Result<Endpoint, TransportError> {
    client_endpoint(client_config(
        RENDEZVOUS_ALPN,
        Some(rendezvous_transport()),
    )?)
}

fn rendezvous_transport() -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(std::time::Duration::from_secs(15)));
    transport.max_idle_timeout(Some(
        quinn::VarInt::from_u32(RENDEZVOUS_IDLE_TIMEOUT_MS).into(),
    ));
    transport
}

fn neutral_client_config(service: Service) -> Result<ClientConfig, TransportError> {
    let transport = match service {
        Service::Mixnet => Some(send_only_transport()),
        Service::Rendezvous => Some(rendezvous_transport()),
        Service::Mailbox | Service::Gossip | Service::RendezvousQuery => None,
    };
    client_config(NEUTRAL_ALPN, transport)
}

pub async fn connect_relay(
    endpoint: &Endpoint,
    addr: SocketAddr,
    service: Service,
    label: Label,
) -> Result<quinn::Connection, TransportError> {
    if label == Label::Former {
        return Ok(endpoint.connect(addr, FORMER_SERVER_NAME)?.await?);
    }
    let conn = endpoint
        .connect_with(
            neutral_client_config(service)?,
            addr,
            &addr.ip().to_string(),
        )?
        .await?;
    let mut stream = conn.open_uni().await?;
    stream.write_all(&[service as u8]).await?;
    stream.finish().ok();
    Ok(conn)
}

async fn write_handshake_msg(send: &mut SendStream, msg: &[u8]) -> Result<(), TransportError> {
    if msg.len() > MAX_HANDSHAKE_MSG {
        return Err(TransportError::BadHandshake);
    }
    let len = msg.len() as u16;
    send.write_all(&len.to_be_bytes()).await?;
    send.write_all(msg).await?;
    Ok(())
}

const HANDSHAKE_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

async fn read_handshake_msg(
    recv: &mut RecvStream,
    buf: &mut [u8; MAX_HANDSHAKE_MSG],
) -> Result<usize, TransportError> {
    let mut len_bytes = [0u8; 2];
    tokio::time::timeout(HANDSHAKE_READ_TIMEOUT, recv.read_exact(&mut len_bytes))
        .await
        .map_err(|_| TransportError::BadHandshake)??;
    let len = u16::from_be_bytes(len_bytes) as usize;
    if len > MAX_HANDSHAKE_MSG {
        return Err(TransportError::BadHandshake);
    }
    tokio::time::timeout(HANDSHAKE_READ_TIMEOUT, recv.read_exact(&mut buf[..len]))
        .await
        .map_err(|_| TransportError::BadHandshake)??;
    Ok(len)
}

fn noise_builder<'a>(pattern: &str) -> Result<snow::Builder<'a>, TransportError> {
    Ok(snow::Builder::with_resolver(
        pattern.parse()?,
        Box::new(crate::static_key::ZeroizingResolver),
    ))
}

pub async fn noise_responder_handshake(
    static_sk: &[u8; 32],
    send: &mut SendStream,
    recv: &mut RecvStream,
) -> Result<TransportState, TransportError> {
    Ok(noise_responder_handshake_bound(static_sk, send, recv)
        .await?
        .0)
}

pub async fn noise_responder_handshake_bound(
    static_sk: &[u8; 32],
    send: &mut SendStream,
    recv: &mut RecvStream,
) -> Result<(TransportState, Vec<u8>), TransportError> {
    let mut hs = noise_builder(NOISE_PARAMS)?
        .local_private_key(static_sk)
        .build_responder()?;

    let mut rx = [0u8; MAX_HANDSHAKE_MSG];
    let mut tx = [0u8; MAX_HANDSHAKE_MSG];
    let mut scratch = [0u8; MAX_HANDSHAKE_MSG];

    let n = read_handshake_msg(recv, &mut rx).await?;
    hs.read_message(&rx[..n], &mut scratch)?;

    let n = hs.write_message(&[], &mut tx)?;
    write_handshake_msg(send, &tx[..n]).await?;

    let n = read_handshake_msg(recv, &mut rx).await?;
    hs.read_message(&rx[..n], &mut scratch)?;

    let binding = hs.get_handshake_hash().to_vec();
    let transport = hs.into_transport_mode()?;
    Ok((transport, binding))
}

pub async fn noise_initiator_handshake(
    initiator_sk: &[u8; 32],
    server_static_pk: &[u8; 32],
    send: &mut SendStream,
    recv: &mut RecvStream,
) -> Result<TransportState, TransportError> {
    Ok(
        noise_initiator_handshake_bound(initiator_sk, server_static_pk, send, recv)
            .await?
            .0,
    )
}

pub async fn noise_initiator_handshake_bound(
    initiator_sk: &[u8; 32],
    server_static_pk: &[u8; 32],
    send: &mut SendStream,
    recv: &mut RecvStream,
) -> Result<(TransportState, Vec<u8>), TransportError> {
    let mut hs = noise_builder(NOISE_PARAMS)?
        .local_private_key(initiator_sk)
        .remote_public_key(server_static_pk)
        .build_initiator()?;

    let mut tx = [0u8; MAX_HANDSHAKE_MSG];
    let mut rx = [0u8; MAX_HANDSHAKE_MSG];
    let mut scratch = [0u8; MAX_HANDSHAKE_MSG];

    let n = hs.write_message(&[], &mut tx)?;
    write_handshake_msg(send, &tx[..n]).await?;

    let n = read_handshake_msg(recv, &mut rx).await?;
    hs.read_message(&rx[..n], &mut scratch)?;

    let n = hs.write_message(&[], &mut tx)?;
    write_handshake_msg(send, &tx[..n]).await?;

    let binding = hs.get_handshake_hash().to_vec();
    let transport = hs.into_transport_mode()?;
    Ok((transport, binding))
}

pub async fn noise_ik_responder_handshake(
    static_sk: &[u8; 32],
    send: &mut SendStream,
    recv: &mut RecvStream,
) -> Result<(TransportState, [u8; 32]), TransportError> {
    let mut hs = noise_builder(NOISE_IK_PARAMS)?
        .local_private_key(static_sk)
        .build_responder()?;

    let mut rx = [0u8; MAX_HANDSHAKE_MSG];
    let mut tx = [0u8; MAX_HANDSHAKE_MSG];
    let mut scratch = [0u8; MAX_HANDSHAKE_MSG];

    let n = read_handshake_msg(recv, &mut rx).await?;
    hs.read_message(&rx[..n], &mut scratch)?;
    let remote = hs.get_remote_static().ok_or(TransportError::BadHandshake)?;
    if remote.len() != 32 {
        return Err(TransportError::BadHandshake);
    }
    let mut remote_pk = [0u8; 32];
    remote_pk.copy_from_slice(remote);

    let n = hs.write_message(&[], &mut tx)?;
    write_handshake_msg(send, &tx[..n]).await?;

    let transport = hs.into_transport_mode()?;
    Ok((transport, remote_pk))
}

pub async fn noise_ik_initiator_handshake(
    initiator_sk: &[u8; 32],
    responder_static_pk: &[u8; 32],
    send: &mut SendStream,
    recv: &mut RecvStream,
) -> Result<TransportState, TransportError> {
    let mut hs = noise_builder(NOISE_IK_PARAMS)?
        .local_private_key(initiator_sk)
        .remote_public_key(responder_static_pk)
        .build_initiator()?;

    let mut tx = [0u8; MAX_HANDSHAKE_MSG];
    let mut rx = [0u8; MAX_HANDSHAKE_MSG];
    let mut scratch = [0u8; MAX_HANDSHAKE_MSG];

    let n = hs.write_message(&[], &mut tx)?;
    write_handshake_msg(send, &tx[..n]).await?;
    let n = read_handshake_msg(recv, &mut rx).await?;
    hs.read_message(&rx[..n], &mut scratch)?;

    let transport = hs.into_transport_mode()?;
    Ok(transport)
}

pub type QuerierKeys = Arc<std::sync::RwLock<Vec<[u8; 32]>>>;

pub const MAX_QUERIER_KEYS: usize = 16;

pub fn querier_keys(pinned: Option<[u8; 32]>) -> QuerierKeys {
    Arc::new(std::sync::RwLock::new(pinned.into_iter().collect()))
}

pub fn add_querier_key(keys: &QuerierKeys, pk: [u8; 32]) {
    let mut held = keys
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if held.contains(&pk) || held.len() >= MAX_QUERIER_KEYS {
        return;
    }
    held.push(pk);
}

fn querier_known(keys: &QuerierKeys, pk: &[u8; 32]) -> bool {
    keys.read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains(pk)
}

fn no_querier_known(keys: &QuerierKeys) -> bool {
    keys.read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .is_empty()
}

pub async fn serve_rendezvous_query(
    conn: quinn::Connection,
    static_sk: StaticKey,
    queriers: Option<QuerierKeys>,
    table: crate::rendezvous::RendezvousTable,
) -> Result<(), TransportError> {
    serve_rendezvous_query_within(conn, static_sk, queriers, table, Timeouts::default()).await
}

pub async fn serve_rendezvous_query_within(
    conn: quinn::Connection,
    static_sk: StaticKey,
    queriers: Option<QuerierKeys>,
    table: crate::rendezvous::RendezvousTable,
    timeouts: Timeouts,
) -> Result<(), TransportError> {
    let Some(queriers) = queriers.filter(|keys| !no_querier_known(keys)) else {
        return Err(TransportError::BadHandshake);
    };
    let (mut send, mut recv, mut noise, querier_pk) = within(timeouts.handshake, async {
        let (mut send, mut recv) = conn.accept_bi().await?;
        let (noise, querier_pk) = {
            let sk = static_sk.get().ok_or(TransportError::KeyWiped)?;
            noise_ik_responder_handshake(&sk, &mut send, &mut recv).await?
        };
        Ok((send, recv, noise, querier_pk))
    })
    .await?;
    if !querier_known(&queriers, &querier_pk) {
        return Err(TransportError::BadHandshake);
    }
    let mut buf = Vec::new();
    let bounds = ReadBounds {
        idle: timeouts.idle,
        deadline: tokio::time::Instant::now() + timeouts.request,
    };
    let n = read_one_noise_msg_within(&mut noise, &mut recv, &mut buf, Some(bounds)).await?;
    if n != 32 {
        return Err(TransportError::BadHandshake);
    }
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&buf[..32]);
    let hosted = table.get(&pk).await.is_some();
    within(
        timeouts.write,
        write_one_noise_msg(&mut noise, &mut send, &[u8::from(hosted)]),
    )
    .await?;
    send.finish().ok();
    let _ = tokio::time::timeout(timeouts.write, send.stopped()).await;
    Ok(())
}

pub async fn probe_rendezvous_hosting(
    r_addr: SocketAddr,
    r_pk: &[u8; 32],
    authority_pop_sk: &[u8; 32],
    n_pk: &[u8; 32],
    timeout: std::time::Duration,
) -> Result<bool, TransportError> {
    let fut = async {
        let endpoint = client_endpoint(client_config(RENDEZVOUS_QUERY_ALPN, None)?)?;
        let conn = endpoint.connect(r_addr, "gotham-relay.local")?.await?;
        let (mut send, mut recv) = conn.open_bi().await?;
        let mut noise =
            noise_ik_initiator_handshake(authority_pop_sk, r_pk, &mut send, &mut recv).await?;
        write_one_noise_msg(&mut noise, &mut send, n_pk).await?;
        let mut buf = Vec::new();
        let n = read_one_noise_msg(&mut noise, &mut recv, &mut buf).await?;
        conn.close(0u32.into(), b"query done");
        endpoint.wait_idle().await;
        Ok::<bool, TransportError>(n >= 1 && buf.first() == Some(&1u8))
    };
    match tokio::time::timeout(timeout, fut).await {
        Ok(res) => res,
        Err(_) => Err(TransportError::Unreachable(timeout)),
    }
}

pub async fn probe_relay_liveness(
    addr: SocketAddr,
    expected_pk: &[u8; 32],
    initiator_sk: &[u8; 32],
    timeout: std::time::Duration,
) -> Result<(), TransportError> {
    probe_relay_liveness_as(addr, expected_pk, initiator_sk, timeout, Label::Former).await
}

pub async fn probe_relay_liveness_as(
    addr: SocketAddr,
    expected_pk: &[u8; 32],
    initiator_sk: &[u8; 32],
    timeout: std::time::Duration,
    label: Label,
) -> Result<(), TransportError> {
    let fut = async {
        let endpoint = build_client_endpoint()?;
        let conn = connect_relay(&endpoint, addr, Service::Mixnet, label).await?;
        let (mut send, mut recv) = conn.open_bi().await?;
        let _ = noise_initiator_handshake(initiator_sk, expected_pk, &mut send, &mut recv).await?;
        conn.close(0u32.into(), b"probe ok");
        endpoint.wait_idle().await;
        Ok::<(), TransportError>(())
    };
    match tokio::time::timeout(timeout, fut).await {
        Ok(res) => res,
        Err(_) => Err(TransportError::Unreachable(timeout)),
    }
}

pub async fn write_noise_frame(
    transport: &mut TransportState,
    send: &mut SendStream,
    packet: &[u8],
) -> Result<(), TransportError> {
    if packet.len() != PACKET_SIZE {
        return Err(TransportError::BadHandshake);
    }
    let mut frame = vec![0u8; FRAME_LEN];
    let n = transport.write_message(packet, &mut frame)?;
    debug_assert_eq!(n, FRAME_LEN);
    send.write_all(&frame).await?;
    Ok(())
}

pub async fn read_noise_frame(
    transport: &mut TransportState,
    recv: &mut RecvStream,
) -> Result<Vec<u8>, TransportError> {
    let mut frame = vec![0u8; FRAME_LEN];
    recv.read_exact(&mut frame).await?;
    let mut packet = vec![0u8; PACKET_SIZE];
    let n = transport.read_message(&frame, &mut packet)?;
    debug_assert_eq!(n, PACKET_SIZE);
    Ok(packet)
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) async fn write_one_noise_msg(
    transport: &mut TransportState,
    send: &mut SendStream,
    msg: &[u8],
) -> Result<(), TransportError> {
    let mut buf = vec![0u8; msg.len() + NOISE_TAG_LEN];
    let n = transport.write_message(msg, &mut buf)?;
    let len = u16::try_from(n).map_err(|_| TransportError::BadHandshake)?;
    send.write_all(&len.to_be_bytes()).await?;
    send.write_all(&buf[..n]).await?;
    Ok(())
}

#[derive(Debug, Clone, Copy)]
pub struct ReadBounds {
    pub idle: std::time::Duration,
    pub deadline: tokio::time::Instant,
}

async fn read_exact_within(
    recv: &mut RecvStream,
    buf: &mut [u8],
    bounds: Option<ReadBounds>,
) -> Result<(), TransportError> {
    let Some(bounds) = bounds else {
        recv.read_exact(buf).await?;
        return Ok(());
    };
    let mut filled = 0;
    while filled < buf.len() {
        let until = bounds
            .deadline
            .min(tokio::time::Instant::now() + bounds.idle);
        match tokio::time::timeout_at(until, recv.read(&mut buf[filled..])).await {
            Err(_) => return Err(TransportError::Stalled),
            Ok(Ok(Some(n))) if n > 0 => filled += n,
            Ok(Ok(_)) => return Err(quinn::ReadExactError::FinishedEarly(filled).into()),
            Ok(Err(e)) => return Err(quinn::ReadExactError::ReadError(e).into()),
        }
    }
    Ok(())
}

async fn read_one_noise_msg(
    transport: &mut TransportState,
    recv: &mut RecvStream,
    out: &mut Vec<u8>,
) -> Result<usize, TransportError> {
    read_one_noise_msg_within(transport, recv, out, None).await
}

async fn read_one_noise_msg_within(
    transport: &mut TransportState,
    recv: &mut RecvStream,
    out: &mut Vec<u8>,
    bounds: Option<ReadBounds>,
) -> Result<usize, TransportError> {
    let mut len_bytes = [0u8; 2];
    read_exact_within(recv, &mut len_bytes, bounds).await?;
    let clen = u16::from_be_bytes(len_bytes) as usize;
    if !((NOISE_TAG_LEN + 1)..=NOISE_CHUNK + NOISE_TAG_LEN).contains(&clen) {
        return Err(TransportError::BadHandshake);
    }
    let mut cbuf = vec![0u8; clen];
    read_exact_within(recv, &mut cbuf, bounds).await?;
    let start = out.len();
    out.resize(start + clen, 0);
    let n = transport.read_message(&cbuf, &mut out[start..])?;
    out.truncate(start + n);
    Ok(n)
}

pub async fn write_noise_blob(
    transport: &mut TransportState,
    send: &mut SendStream,
    blob: &[u8],
) -> Result<(), TransportError> {
    if blob.len() > MAX_MAILBOX_FRAME {
        return Err(TransportError::BadHandshake);
    }
    let header = (blob.len() as u32).to_be_bytes();
    write_one_noise_msg(transport, send, &header).await?;
    for chunk in blob.chunks(NOISE_CHUNK) {
        write_one_noise_msg(transport, send, chunk).await?;
    }
    Ok(())
}

pub async fn write_noise_blob_within(
    transport: &mut TransportState,
    send: &mut SendStream,
    blob: &[u8],
    per_piece: std::time::Duration,
) -> Result<(), TransportError> {
    if blob.len() > MAX_MAILBOX_FRAME {
        return Err(TransportError::BadHandshake);
    }
    let header = (blob.len() as u32).to_be_bytes();
    within(per_piece, write_one_noise_msg(transport, send, &header)).await?;
    for chunk in blob.chunks(NOISE_CHUNK) {
        within(per_piece, write_one_noise_msg(transport, send, chunk)).await?;
    }
    Ok(())
}

pub async fn read_noise_blob(
    transport: &mut TransportState,
    recv: &mut RecvStream,
) -> Result<Vec<u8>, TransportError> {
    read_noise_blob_capped(transport, recv, MAX_MAILBOX_FRAME).await
}

pub async fn read_noise_blob_capped(
    transport: &mut TransportState,
    recv: &mut RecvStream,
    max_frame: usize,
) -> Result<Vec<u8>, TransportError> {
    read_blob_within(transport, recv, max_frame, None).await
}

pub async fn read_noise_blob_bounded(
    transport: &mut TransportState,
    recv: &mut RecvStream,
    max_frame: usize,
    bounds: ReadBounds,
) -> Result<Vec<u8>, TransportError> {
    read_blob_within(transport, recv, max_frame, Some(bounds)).await
}

async fn read_blob_within(
    transport: &mut TransportState,
    recv: &mut RecvStream,
    max_frame: usize,
    bounds: Option<ReadBounds>,
) -> Result<Vec<u8>, TransportError> {
    let mut header = Vec::with_capacity(4);
    read_one_noise_msg_within(transport, recv, &mut header, bounds).await?;
    if header.len() != 4 {
        return Err(TransportError::BadHandshake);
    }
    let total = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    if total > max_frame {
        return Err(TransportError::BadHandshake);
    }
    let mut out = Vec::with_capacity(total.min(1 << 20));
    while out.len() < total {
        let before = out.len();
        read_one_noise_msg_within(transport, recv, &mut out, bounds).await?;
        if out.len() <= before || out.len() > total {
            return Err(TransportError::BadHandshake);
        }
    }
    Ok(out)
}

const MAILBOX_FETCH_BUDGET: usize = 1024 * 1024;

const SURB_REPLY_BUDGET: usize = crate::client::MAX_PAYLOAD_SIZE - 4 - DELIVERY_FRAMING_LEN;

const SURB_REPLY_HOLD_SECS: u64 = 2 * FORWARD_TIMEOUT.as_secs() + 20;

const MAX_MAILBOX_REQUESTS_PER_CONN: usize = 512;

static ALLOW_UNAUTH_MAILBOX_FETCH: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub fn set_allow_unauthenticated_mailbox_fetch(yes: bool) {
    ALLOW_UNAUTH_MAILBOX_FETCH.store(yes, std::sync::atomic::Ordering::Relaxed);
}

#[must_use]
pub fn allow_unauthenticated_mailbox_fetch() -> bool {
    ALLOW_UNAUTH_MAILBOX_FETCH.load(std::sync::atomic::Ordering::Relaxed)
}

pub async fn serve_mailbox_connection_within(
    conn: quinn::Connection,
    static_sk: StaticKey,
    mailbox: Arc<Mutex<Mailbox>>,
    allow_unauthenticated_fetch: bool,
    timeouts: Timeouts,
) -> Result<(), TransportError> {
    let depositor = Depositor::Direct(conn.remote_address().ip());
    let request_cap = mailbox.lock().await.policy().max_request_frame();
    let (mut send, mut recv, mut noise, binding) = within(timeouts.handshake, async {
        let (mut send, mut recv) = conn.accept_bi().await?;
        let (noise, binding) = {
            let sk = static_sk.get().ok_or(TransportError::KeyWiped)?;
            noise_responder_handshake_bound(&sk, &mut send, &mut recv).await?
        };
        Ok((send, recv, noise, binding))
    })
    .await?;
    debug!("noise handshake completed for mailbox conn");

    let mut served = 0usize;
    loop {
        let bounds = ReadBounds {
            idle: timeouts.idle,
            deadline: tokio::time::Instant::now() + timeouts.request,
        };
        let blob = match read_noise_blob_bounded(&mut noise, &mut recv, request_cap, bounds).await {
            Ok(b) => b,
            Err(TransportError::Read(_)) | Err(TransportError::Io(_)) => break,
            Err(TransportError::Stalled) => {
                conn.close(CLOSE_IDLE.into(), b"idle");
                break;
            }
            Err(e) => return Err(e),
        };
        served += 1;
        if served > MAX_MAILBOX_REQUESTS_PER_CONN {
            debug!(
                served,
                "mailbox connection exceeded its request budget — closing"
            );
            let bytes = MailboxResponse::Error(MailboxWireError::RateLimited)
                .to_bytes()
                .map_err(|_| TransportError::BadHandshake)?;
            write_noise_blob_within(&mut noise, &mut send, &bytes, timeouts.write)
                .await
                .ok();
            break;
        }
        let resp = match MailboxRequest::from_bytes(&blob) {
            Ok(MailboxRequest::Deposit {
                id,
                sealed,
                ttl_secs,
            }) => {
                let now = now_unix();
                let mut mb = mailbox.lock().await;
                match mb.deposit_from(depositor, id, sealed, now, ttl_secs) {
                    Ok(()) => MailboxResponse::Ack,
                    Err(e) => MailboxResponse::Error(e.into()),
                }
            }
            Ok(MailboxRequest::Fetch { id, auth }) => match auth {
                Some(a)
                    if static_sk.get().is_some_and(|sk| {
                        let secret = x25519_dalek::StaticSecret::from(*sk);
                        let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(a.pk));
                        a.verify(shared.as_bytes(), &binding, &id)
                    }) =>
                {
                    let now = now_unix();
                    let mut mb = mailbox.lock().await;
                    let (sealed, more) = mb.fetch_batch(&id, now, MAILBOX_FETCH_BUDGET);
                    MailboxResponse::Delivery { sealed, more }
                }
                Some(_) => {
                    debug!("mailbox fetch: bad possession proof — refused");
                    MailboxResponse::Error(MailboxWireError::Unauthorized)
                }
                None if allow_unauthenticated_fetch => {
                    tracing::warn!(
                        "mailbox fetch served WITHOUT a possession proof — \
                             this relay allows remote message deletion by anyone \
                             holding a recipient's public key. Drop \
                             --allow-unauthenticated-mailbox-fetch once clients have updated."
                    );
                    let now = now_unix();
                    let mut mb = mailbox.lock().await;
                    let (sealed, more) = mb.fetch_batch(&id, now, MAILBOX_FETCH_BUDGET);
                    MailboxResponse::Delivery { sealed, more }
                }
                None => {
                    debug!("mailbox fetch: no possession proof — refused");
                    MailboxResponse::Error(MailboxWireError::Unauthorized)
                }
            },
            Ok(MailboxRequest::FetchWithSurb { .. }) => {
                MailboxResponse::Error(MailboxWireError::Malformed)
            }
            Err(_) => MailboxResponse::Error(MailboxWireError::Malformed),
        };
        let bytes = resp.to_bytes().map_err(|_| TransportError::BadHandshake)?;
        write_noise_blob_within(&mut noise, &mut send, &bytes, timeouts.write).await?;
    }
    Ok(())
}

pub async fn serve_gossip_connection_within(
    conn: quinn::Connection,
    static_sk: StaticKey,
    roster: Arc<Mutex<Roster>>,
    set: Arc<AuthoritySet>,
    timeouts: Timeouts,
) -> Result<(), TransportError> {
    let (mut send, mut recv, mut noise) = within(timeouts.handshake, async {
        let (mut send, mut recv) = conn.accept_bi().await?;
        let noise = {
            let sk = static_sk.get().ok_or(TransportError::KeyWiped)?;
            noise_responder_handshake(&sk, &mut send, &mut recv).await?
        };
        Ok((send, recv, noise))
    })
    .await?;
    debug!("noise handshake completed for gossip conn");

    loop {
        let bounds = ReadBounds {
            idle: timeouts.idle,
            deadline: tokio::time::Instant::now() + timeouts.request,
        };
        let blob =
            match read_noise_blob_bounded(&mut noise, &mut recv, MAX_GOSSIP_FRAME, bounds).await {
                Ok(b) => b,
                Err(TransportError::Read(_)) | Err(TransportError::Io(_)) => break,
                Err(TransportError::Stalled) => {
                    conn.close(CLOSE_IDLE.into(), b"idle");
                    break;
                }
                Err(e) => return Err(e),
            };
        if let Ok(peer) = rmp_serde::from_slice::<Roster>(&blob) {
            let now = now_unix();
            let verified = Roster::verify_incoming(&peer, &set, now);
            let delta = {
                let mut r = roster.lock().await;
                r.splice_verified(&verified)
            };
            if delta > 0 {
                debug!(delta, "gossip: merged peer roster");
            }
        }
        let ours = { roster.lock().await.clone() };
        let bytes = rmp_serde::to_vec_named(&ours).map_err(|_| TransportError::BadHandshake)?;
        write_noise_blob_within(&mut noise, &mut send, &bytes, timeouts.write).await?;
    }
    Ok(())
}

fn negotiated_alpn(conn: &quinn::Connection) -> Option<Vec<u8>> {
    let data = conn.handshake_data()?;
    let hd = data
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .ok()?;
    hd.protocol
}

pub async fn serve_connection(
    conn: quinn::Connection,
    static_sk: StaticKey,
    relay: Arc<Mutex<Relay>>,
    pool: Arc<ConnectionPool>,
    delivery: Option<DeliveryHandler>,
) -> Result<(), TransportError> {
    serve_connection_within(conn, static_sk, relay, pool, delivery, Timeouts::default()).await
}

pub async fn serve_connection_within(
    conn: quinn::Connection,
    static_sk: StaticKey,
    relay: Arc<Mutex<Relay>>,
    pool: Arc<ConnectionPool>,
    delivery: Option<DeliveryHandler>,
    timeouts: Timeouts,
) -> Result<(), TransportError> {
    let src_ip = conn.remote_address().ip();
    let (_send, mut recv, mut noise) = within(timeouts.handshake, async {
        let (mut send, mut recv) = conn.accept_bi().await?;
        let noise = {
            let sk = static_sk.get().ok_or(TransportError::KeyWiped)?;
            noise_responder_handshake(&sk, &mut send, &mut recv).await?
        };
        Ok((send, recv, noise))
    })
    .await?;
    debug!("noise handshake completed for inbound conn");

    let mut useful_until = tokio::time::Instant::now() + timeouts.idle;
    loop {
        let packet =
            match tokio::time::timeout_at(useful_until, read_noise_frame(&mut noise, &mut recv))
                .await
            {
                Err(_) => {
                    debug!("no usable frame in time — closing the connection");
                    conn.close(CLOSE_IDLE.into(), b"idle");
                    break;
                }
                Ok(Ok(p)) => p,
                Ok(Err(TransportError::Read(_))) | Ok(Err(TransportError::Io(_))) => break,
                Ok(Err(e)) => return Err(e),
            };

        let outcome = {
            let mut r = relay.lock().await;
            let mut rng = rand::thread_rng();
            r.process_from(&mut rng, &packet, src_ip)
        };
        if !matches!(
            outcome,
            ProcessOutcome::Drop(DropReason::BadMac | DropReason::Malformed)
        ) {
            useful_until = tokio::time::Instant::now() + timeouts.idle;
        }
        dispatch_outcome(outcome, Some(src_ip), &pool, &delivery);
    }

    Ok(())
}

fn dispatch_outcome(
    outcome: ProcessOutcome,
    source: Option<std::net::IpAddr>,
    pool: &Arc<ConnectionPool>,
    delivery: &Option<DeliveryHandler>,
) {
    match outcome {
        ProcessOutcome::Drop(reason) => {
            debug!(?reason, "dropped");
        }
        ProcessOutcome::DeliverLocal { delay, payload } => {
            let Some(slot) = pool.reserve_slot(source) else {
                debug!("dropped: too many packets already waiting");
                return;
            };
            let delivery = delivery.clone();
            tokio::spawn(async move {
                let _slot = slot;
                tokio::time::sleep(delay).await;
                debug!(payload_len = payload.len(), "delivered locally");
                if let Some(handler) = &delivery {
                    handler(source, payload.into_vec());
                }
            });
        }
        ProcessOutcome::Forward {
            next_addr,
            next_node_id,
            delay,
            via_rendezvous,
            packet,
        } => {
            if !via_rendezvous
                && pool
                    .next_hops()
                    .check(std::net::SocketAddr::V4(next_addr), source)
                    .is_err()
            {
                debug!("dropped: next hop refused");
                return;
            }
            let Some(slot) = pool.reserve_slot(source) else {
                debug!("dropped: too many packets already waiting");
                return;
            };
            debug!("forward outcome");
            let pool = Arc::clone(pool);
            tokio::spawn(async move {
                let _slot = slot;
                tokio::time::sleep(delay).await;
                if via_rendezvous {
                    match pool.rendezvous().push(&next_node_id, &packet).await {
                        Ok(true) => debug!("forward via rendezvous ok"),
                        Ok(false) => debug!("rendezvous forward dropped: no live tunnel"),
                        Err(e) => warn!(error = %e.kind(), "rendezvous push failed"),
                    }
                } else {
                    match pool
                        .send_from(
                            std::net::SocketAddr::V4(next_addr),
                            next_node_id,
                            &packet,
                            source,
                        )
                        .await
                    {
                        Ok(()) => debug!("forward via pool ok"),
                        Err(e) => warn!(error = %e.kind(), "forward via pool failed"),
                    }
                }
            });
        }
    }
}

pub async fn forward_packet_within(
    endpoint: &Endpoint,
    addr: SocketAddr,
    peer_pk: &[u8; 32],
    my_sk: &[u8; 32],
    packet: &[u8],
    limit: std::time::Duration,
) -> Result<(), TransportError> {
    forward_labelled(endpoint, addr, peer_pk, my_sk, packet, limit, Label::Former).await
}

async fn forward_labelled(
    endpoint: &Endpoint,
    addr: SocketAddr,
    peer_pk: &[u8; 32],
    my_sk: &[u8; 32],
    packet: &[u8],
    limit: std::time::Duration,
    label: Label,
) -> Result<(), TransportError> {
    within(limit, async {
        let conn = connect_relay(endpoint, addr, Service::Mixnet, label).await?;
        let (mut send, mut recv) = conn.open_bi().await?;
        let mut noise = noise_initiator_handshake(my_sk, peer_pk, &mut send, &mut recv).await?;
        write_noise_frame(&mut noise, &mut send, packet).await?;
        send.finish().ok();
        let _ = send.stopped().await;
        Ok(())
    })
    .await
}

pub async fn forward_packet(
    endpoint: &Endpoint,
    addr: SocketAddr,
    peer_pk: &[u8; 32],
    my_sk: &[u8; 32],
    packet: &[u8],
) -> Result<(), TransportError> {
    forward_packet_within(endpoint, addr, peer_pk, my_sk, packet, FORWARD_TIMEOUT).await
}

pub async fn forward_packet_as(
    endpoint: &Endpoint,
    addr: SocketAddr,
    peer_pk: &[u8; 32],
    my_sk: &[u8; 32],
    packet: &[u8],
    label: Label,
) -> Result<(), TransportError> {
    forward_labelled(
        endpoint,
        addr,
        peer_pk,
        my_sk,
        packet,
        FORWARD_TIMEOUT,
        label,
    )
    .await
}

fn spawn_replay_persistence(relay: Arc<Mutex<Relay>>) {
    const INTERVAL: std::time::Duration = std::time::Duration::from_secs(600);
    tokio::spawn(async move {
        if !relay.lock().await.persists_replay() {
            return;
        }
        let mut ticker = tokio::time::interval(INTERVAL);
        loop {
            ticker.tick().await;
            let Some((buf, path)) = relay.lock().await.encode_replay() else {
                continue;
            };
            let written = tokio::task::spawn_blocking(move || {
                crate::replay::persist::write_encoded(&buf, &path)
            })
            .await;
            match written {
                Ok(Ok(n)) => debug!(entries = n, "replay cache persisted"),
                Ok(Err(e)) => {
                    relay.lock().await.replay_not_written();
                    warn!(error = %e, "could not persist the replay cache");
                }
                Err(e) => warn!(error = %e, "replay persistence task panicked"),
            }
        }
    });
}

pub async fn run_rendezvous_relay(
    r_addr: SocketAddr,
    r_pk: [u8; 32],
    my_sk: StaticKey,
    relay: Relay,
    delivery: Option<DeliveryHandler>,
) -> Result<(), TransportError> {
    run_rendezvous_relay_shared(
        r_addr,
        r_pk,
        my_sk,
        Arc::new(Mutex::new(relay)),
        delivery,
        Arc::default(),
    )
    .await
}

pub async fn run_rendezvous_relay_shared(
    r_addr: SocketAddr,
    r_pk: [u8; 32],
    my_sk: StaticKey,
    relay: Arc<Mutex<Relay>>,
    delivery: Option<DeliveryHandler>,
    next_hops: Arc<NextHops>,
) -> Result<(), TransportError> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = build_client_endpoint()?;
    let pool = Arc::new(ConnectionPool::new(client, my_sk.clone()).with_next_hops(next_hops));
    spawn_replay_persistence(Arc::clone(&relay));
    let (tx, rx) = tokio::sync::mpsc::channel(crate::rendezvous::RENDEZVOUS_INBOUND_QUEUE);
    info!("starting as a CGNAT (rendezvous-hosted) relay — inbound via R only");
    tokio::spawn(crate::rendezvous::run_rendezvous_client(
        r_addr, r_pk, my_sk, tx,
    ));
    run_rendezvous_inbound(rx, relay, pool, delivery).await;
    Ok(())
}

pub async fn run_rendezvous_inbound(
    mut inbound_rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    relay: Arc<Mutex<Relay>>,
    pool: Arc<ConnectionPool>,
    delivery: Option<DeliveryHandler>,
) {
    while let Some(packet) = inbound_rx.recv().await {
        let outcome = {
            let mut r = relay.lock().await;
            let mut rng = rand::thread_rng();
            r.process(&mut rng, &packet)
        };
        dispatch_outcome(outcome, None, &pool, &delivery);
    }
}

pub async fn run_relay_listener(
    listen_addr: SocketAddr,
    static_sk: StaticKey,
    relay: Relay,
    delivery: Option<DeliveryHandler>,
) -> Result<(), TransportError> {
    run_relay_listener_with_mailbox(listen_addr, static_sk, relay, delivery, None).await
}

pub async fn run_relay_listener_with_mailbox(
    listen_addr: SocketAddr,
    static_sk: StaticKey,
    relay: Relay,
    delivery: Option<DeliveryHandler>,
    mailbox: Option<Arc<Mutex<Mailbox>>>,
) -> Result<(), TransportError> {
    run_relay_listener_with_services(listen_addr, static_sk, relay, delivery, mailbox, None, None)
        .await
}

pub async fn run_relay_listener_with_services(
    listen_addr: SocketAddr,
    static_sk: StaticKey,
    relay: Relay,
    delivery: Option<DeliveryHandler>,
    mailbox: Option<Arc<Mutex<Mailbox>>>,
    gossip: Option<GossipService>,
    rendezvous_queriers: Option<QuerierKeys>,
) -> Result<(), TransportError> {
    run_relay_listener_with_services_shared(
        listen_addr,
        static_sk,
        Arc::new(Mutex::new(relay)),
        delivery,
        mailbox,
        gossip,
        rendezvous_queriers,
    )
    .await
}

pub async fn run_relay_listener_with_services_shared(
    listen_addr: SocketAddr,
    static_sk: StaticKey,
    relay: Arc<Mutex<Relay>>,
    delivery: Option<DeliveryHandler>,
    mailbox: Option<Arc<Mutex<Mailbox>>>,
    gossip: Option<GossipService>,
    rendezvous_queriers: Option<QuerierKeys>,
) -> Result<(), TransportError> {
    run_relay_listener_with_limits(
        listen_addr,
        static_sk,
        relay,
        RelayServices {
            delivery,
            mailbox,
            gossip,
            rendezvous_queriers,
            next_hops: Arc::default(),
        },
        ServeLimits::default(),
    )
    .await
}

pub async fn run_relay_listener_with_limits(
    listen_addr: SocketAddr,
    static_sk: StaticKey,
    relay: Arc<Mutex<Relay>>,
    services: RelayServices,
    limits: ServeLimits,
) -> Result<(), TransportError> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let server = build_server_endpoint(listen_addr)?;
    serve_endpoint_with_limits(server, static_sk, relay, services, limits).await
}

pub async fn serve_endpoint(
    endpoint: Endpoint,
    static_sk: StaticKey,
    relay: Relay,
    delivery: Option<DeliveryHandler>,
) -> Result<(), TransportError> {
    serve_endpoint_with_services(endpoint, static_sk, relay, delivery, None, None, None).await
}

pub async fn serve_endpoint_with_mailbox(
    endpoint: Endpoint,
    static_sk: StaticKey,
    relay: Relay,
    delivery: Option<DeliveryHandler>,
    mailbox: Option<Arc<Mutex<Mailbox>>>,
) -> Result<(), TransportError> {
    serve_endpoint_with_services(endpoint, static_sk, relay, delivery, mailbox, None, None).await
}

#[derive(Clone)]
pub struct GossipService {
    pub roster: Arc<Mutex<Roster>>,
    pub authority_set: Arc<AuthoritySet>,
}

#[derive(Clone, Default)]
pub struct RelayServices {
    pub delivery: Option<DeliveryHandler>,
    pub mailbox: Option<Arc<Mutex<Mailbox>>>,
    pub gossip: Option<GossipService>,
    pub rendezvous_queriers: Option<QuerierKeys>,
    pub next_hops: Arc<NextHops>,
}

pub async fn serve_endpoint_with_limits(
    endpoint: Endpoint,
    static_sk: StaticKey,
    relay: Arc<Mutex<Relay>>,
    services: RelayServices,
    limits: ServeLimits,
) -> Result<(), TransportError> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = build_client_endpoint()?;
    spawn_replay_persistence(Arc::clone(&relay));
    let pool = Arc::new(
        ConnectionPool::new(client, static_sk.clone())
            .with_next_hops(Arc::clone(&services.next_hops)),
    );
    let bound = endpoint.local_addr().ok();
    if let Some(bound) = bound {
        services.next_hops.add_own(bound);
    }
    info!(
        port = ?bound.map(|a| a.port()),
        mailbox = services.mailbox.is_some(),
        gossip = services.gossip.is_some(),
        "gotham-relay QUIC listener accepting (pooled forwards)"
    );

    let table = ConnectionTable::new(limits);
    crate::limits::spawn_refusal_report(&table);
    while let Some(incoming) = endpoint.accept().await {
        let validated = incoming.remote_address_validated();
        if !validated && table.pending_handshakes() >= limits.retry_above {
            if incoming.may_retry() {
                let _ = incoming.retry();
            } else {
                incoming.refuse();
            }
            continue;
        }
        let Some(handshake) = table.begin_handshake(incoming.remote_address().ip(), validated)
        else {
            debug!("too many handshakes in flight; refusing a new one");
            incoming.refuse();
            continue;
        };
        let table = Arc::clone(&table);
        let relay = Arc::clone(&relay);
        let pool = Arc::clone(&pool);
        let sk = static_sk.clone();
        let services = services.clone();
        tokio::spawn(async move {
            let connecting = match incoming.accept() {
                Ok(connecting) => connecting,
                Err(e) => {
                    debug!(error = ?e, "incoming connection failed");
                    return;
                }
            };
            let conn = match tokio::time::timeout(limits.timeouts.handshake, connecting).await {
                Ok(Ok(conn)) => conn,
                Ok(Err(e)) => {
                    debug!(error = ?e, "incoming connection failed");
                    return;
                }
                Err(_) => {
                    debug!("QUIC handshake did not complete in time");
                    return;
                }
            };
            drop(handshake);
            let Some(_ticket) = table.admit(conn.remote_address().ip()) else {
                debug!("connection cap reached for this source; closing");
                conn.close(CLOSE_BUSY.into(), b"too many connections");
                return;
            };
            serve_admitted(conn, sk, relay, pool, services, limits.timeouts).await;
        });
    }
    Ok(())
}

async fn read_service(conn: &quinn::Connection) -> Option<Service> {
    conn.set_max_concurrent_uni_streams(quinn::VarInt::from_u32(1));
    let asked = tokio::time::timeout(SERVICE_BYTE_TIMEOUT, async {
        let mut stream = conn.accept_uni().await.ok()?;
        match stream.read_to_end(1).await.ok()?.as_slice() {
            [byte] => Service::from_byte(*byte),
            _ => None,
        }
    })
    .await;
    conn.set_max_concurrent_uni_streams(quinn::VarInt::from_u32(0));
    asked.ok().flatten()
}

async fn serve_admitted(
    conn: quinn::Connection,
    sk: StaticKey,
    relay: Arc<Mutex<Relay>>,
    pool: Arc<ConnectionPool>,
    services: RelayServices,
    timeouts: Timeouts,
) {
    let alpn = negotiated_alpn(&conn);
    let service = if alpn.as_deref() == Some(NEUTRAL_ALPN) {
        match read_service(&conn).await {
            Some(service) => service,
            None => {
                debug!("no known service asked for in time");
                conn.close(CLOSE_NO_SERVICE.into(), b"");
                return;
            }
        }
    } else {
        Service::from_former_alpn(alpn.as_deref())
    };
    match service {
        Service::Mailbox => match services.mailbox {
            Some(mb) => {
                if let Err(e) = serve_mailbox_connection_within(
                    conn,
                    sk,
                    mb,
                    allow_unauthenticated_mailbox_fetch(),
                    timeouts,
                )
                .await
                {
                    debug!(error = ?e, "mailbox connection ended");
                }
            }
            None => conn.close(1u32.into(), b"no mailbox here"),
        },
        Service::Gossip => match services.gossip {
            Some(g) => {
                if let Err(e) =
                    serve_gossip_connection_within(conn, sk, g.roster, g.authority_set, timeouts)
                        .await
                {
                    debug!(error = ?e, "gossip connection ended");
                }
            }
            None => conn.close(1u32.into(), b"no gossip here"),
        },
        Service::Rendezvous => {
            if let Err(e) = crate::rendezvous::serve_rendezvous_connection_within(
                conn,
                sk,
                pool.rendezvous().clone(),
                timeouts,
            )
            .await
            {
                debug!(error = ?e, "rendezvous connection ended");
            }
        }
        Service::RendezvousQuery => {
            if let Err(e) = serve_rendezvous_query_within(
                conn,
                sk,
                services.rendezvous_queriers,
                pool.rendezvous().clone(),
                timeouts,
            )
            .await
            {
                debug!(error = ?e, "rendezvous query ended");
            }
        }
        Service::Mixnet => {
            if let Err(e) =
                serve_connection_within(conn, sk, relay, pool, services.delivery, timeouts).await
            {
                debug!(error = ?e, "connection ended");
            }
        }
    }
}

pub async fn serve_endpoint_with_services(
    endpoint: Endpoint,
    static_sk: StaticKey,
    relay: Relay,
    delivery: Option<DeliveryHandler>,
    mailbox: Option<Arc<Mutex<Mailbox>>>,
    gossip: Option<GossipService>,
    rendezvous_queriers: Option<QuerierKeys>,
) -> Result<(), TransportError> {
    serve_endpoint_with_services_shared(
        endpoint,
        static_sk,
        Arc::new(Mutex::new(relay)),
        delivery,
        mailbox,
        gossip,
        rendezvous_queriers,
    )
    .await
}

pub async fn serve_endpoint_with_services_shared(
    endpoint: Endpoint,
    static_sk: StaticKey,
    relay: Arc<Mutex<Relay>>,
    delivery: Option<DeliveryHandler>,
    mailbox: Option<Arc<Mutex<Mailbox>>>,
    gossip: Option<GossipService>,
    rendezvous_queriers: Option<QuerierKeys>,
) -> Result<(), TransportError> {
    serve_endpoint_with_limits(
        endpoint,
        static_sk,
        relay,
        RelayServices {
            delivery,
            mailbox,
            gossip,
            rendezvous_queriers,
            next_hops: Arc::default(),
        },
        ServeLimits::default(),
    )
    .await
}

#[cfg(test)]
mod label_tests;

#[cfg(test)]
pub(crate) mod tests {
    #[tokio::test]
    async fn an_unreachable_relay_says_so_instead_of_blaming_the_handshake() {
        let addr: std::net::SocketAddr = "192.0.2.1:9102".parse().unwrap();
        let err = super::probe_relay_liveness(
            addr,
            &[0u8; 32],
            &[1u8; 32],
            std::time::Duration::from_millis(300),
        )
        .await
        .expect_err("a black-holed address cannot be probed");

        assert!(
            matches!(err, super::TransportError::Unreachable(_)),
            "expected Unreachable, got {err:?}",
        );
        let msg = err.to_string();
        assert!(
            msg.contains("firewall"),
            "must point at the firewall: {msg}"
        );
        assert!(
            !msg.contains("handshake"),
            "must not send the operator hunting for a protocol bug: {msg}",
        );
    }

    use super::*;
    use crypto_gotham::header::{
        derive_route_secrets, flag, mode, wrap_header, RoutingRecord, HEADER_LEN, TRAILER_LEN,
    };
    use rand::{RngCore, SeedableRng};
    use rand_chacha::ChaCha20Rng;
    use std::net::SocketAddrV4;
    use std::sync::Once;
    use x25519_dalek::{PublicKey, StaticSecret};

    static CRYPTO_PROVIDER: Once = Once::new();
    fn init_crypto_provider() {
        CRYPTO_PROVIDER.call_once(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
        });
    }

    fn rng() -> ChaCha20Rng {
        ChaCha20Rng::seed_from_u64(0xBADC0FFEE)
    }

    fn build_2hop_packet(
        rng: &mut ChaCha20Rng,
        relay1_sk: [u8; 32],
        relay2_sk: [u8; 32],
        relay2_addr: SocketAddrV4,
    ) -> Vec<u8> {
        let pks = [
            PublicKey::from(&StaticSecret::from(relay1_sk)).to_bytes(),
            PublicKey::from(&StaticSecret::from(relay2_sk)).to_bytes(),
        ];
        let (alphas, sub_keys) = derive_route_secrets(rng, &pks).unwrap();

        let records = vec![
            RoutingRecord {
                next_ipv4: relay2_addr.ip().octets(),
                next_port: relay2_addr.port(),
                next_node_id: pks[1],
                delay_micros: 0,
                ..RoutingRecord::default()
            },
            RoutingRecord {
                flag: flag::IS_LAST_HOP,
                ..RoutingRecord::default()
            },
        ];
        let mut trailer = [0u8; TRAILER_LEN];
        rng.fill_bytes(&mut trailer);

        let header =
            wrap_header(rng, mode::BALANCED, &alphas, &sub_keys, &records, trailer).unwrap();
        let mut packet = vec![0u8; crypto_gotham::PACKET_SIZE];
        packet[..HEADER_LEN].copy_from_slice(&header.encode());
        for (i, b) in packet[HEADER_LEN..].iter_mut().enumerate() {
            *b = (i % 256) as u8;
        }
        for sub in sub_keys.iter().rev() {
            crypto_gotham::lioness::encrypt(&sub.k_payload, &mut packet[HEADER_LEN..]);
        }
        packet
    }

    async fn spawn_relay(sk: [u8; 32]) -> (SocketAddrV4, tokio::task::JoinHandle<()>) {
        let listen: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let server = build_server_endpoint(listen).unwrap();
        let bound = server.local_addr().unwrap();
        let client = build_client_endpoint().unwrap();
        let relay = Relay::new(sk, 1000, std::time::Duration::from_secs(60), 0);
        let relay = Arc::new(Mutex::new(relay));

        let pool_for_handle = Arc::new(ConnectionPool::new(client, crate::StaticKey::new(&sk)));
        let handle = tokio::spawn(async move {
            while let Some(connecting) = server.accept().await {
                let relay = Arc::clone(&relay);
                let pool = Arc::clone(&pool_for_handle);
                tokio::spawn(async move {
                    if let Ok(conn) = connecting.await {
                        let _ =
                            serve_connection(conn, crate::StaticKey::new(&sk), relay, pool, None)
                                .await;
                    }
                });
            }
        });

        let v4 = match bound {
            SocketAddr::V4(v) => v,
            _ => panic!("expected v4"),
        };
        (v4, handle)
    }

    #[tokio::test]
    async fn probe_verifies_liveness_and_possession() {
        use x25519_dalek::{PublicKey, StaticSecret};
        let sk = [11u8; 32];
        let (addr, _h) = spawn_relay(sk).await;
        let pk = PublicKey::from(&StaticSecret::from(sk)).to_bytes();
        let initiator = [22u8; 32];

        probe_relay_liveness(
            SocketAddr::V4(addr),
            &pk,
            &initiator,
            std::time::Duration::from_secs(5),
        )
        .await
        .expect("probe should succeed against a live relay that holds the key");

        let wrong = [0xAAu8; 32];
        let res = probe_relay_liveness(
            SocketAddr::V4(addr),
            &wrong,
            &initiator,
            std::time::Duration::from_secs(3),
        )
        .await;
        assert!(
            res.is_err(),
            "probe must fail when the responder does not hold the claimed key"
        );
    }

    #[tokio::test]
    async fn probe_fails_for_unreachable_address() {
        let dead: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let res = probe_relay_liveness(
            dead,
            &[7u8; 32],
            &[22u8; 32],
            std::time::Duration::from_secs(2),
        )
        .await;
        assert!(res.is_err(), "probe must fail when nothing is reachable");
    }

    #[tokio::test]
    async fn rdvq_presence_query_requires_authority_auth() {
        init_crypto_provider();
        let mut r = rng();

        let mut r_sk = [0u8; 32];
        r.fill_bytes(&mut r_sk);
        let r_pk = PublicKey::from(&StaticSecret::from(r_sk)).to_bytes();
        let mut auth_sk = [0u8; 32];
        r.fill_bytes(&mut auth_sk);
        let auth_pk = PublicKey::from(&StaticSecret::from(auth_sk)).to_bytes();
        let mut imp_sk = [0u8; 32];
        r.fill_bytes(&mut imp_sk);
        let mut n_pk = [0u8; 32];
        r.fill_bytes(&mut n_pk);

        let server = build_server_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let bound = server.local_addr().unwrap();
        let serve_table = crate::rendezvous::RendezvousTable::new();
        let handle = tokio::spawn(async move {
            while let Some(connecting) = server.accept().await {
                let table = serve_table.clone();
                tokio::spawn(async move {
                    if let Ok(conn) = connecting.await {
                        let _ = serve_rendezvous_query(
                            conn,
                            crate::StaticKey::new(&r_sk),
                            Some(querier_keys(Some(auth_pk))),
                            table,
                        )
                        .await;
                    }
                });
            }
        });

        let hosted = probe_rendezvous_hosting(
            bound,
            &r_pk,
            &auth_sk,
            &n_pk,
            std::time::Duration::from_secs(5),
        )
        .await
        .expect("authority query should complete");
        assert!(!hosted, "empty table ⇒ relay not hosted");

        let as_impostor = probe_rendezvous_hosting(
            bound,
            &r_pk,
            &imp_sk,
            &n_pk,
            std::time::Duration::from_secs(5),
        )
        .await;
        assert!(
            as_impostor.is_err(),
            "a non-authority querier must be rejected"
        );

        handle.abort();
    }

    #[tokio::test]
    async fn every_authority_the_rendezvous_point_knows_gets_an_answer() {
        init_crypto_provider();
        let mut r = rng();
        let mut key = || {
            let mut sk = [0u8; 32];
            r.fill_bytes(&mut sk);
            (sk, PublicKey::from(&StaticSecret::from(sk)).to_bytes())
        };
        let (r_sk, r_pk) = key();
        let (a1_sk, a1_pk) = key();
        let (a2_sk, a2_pk) = key();
        let (a3_sk, a3_pk) = key();
        let (imp_sk, _) = key();
        let (_, n_pk) = key();

        let queriers = querier_keys(Some(a1_pk));
        add_querier_key(&queriers, a2_pk);

        let server = build_server_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let bound = server.local_addr().unwrap();
        let serve_table = crate::rendezvous::RendezvousTable::new();
        let served = queriers.clone();
        let handle = tokio::spawn(async move {
            while let Some(connecting) = server.accept().await {
                let table = serve_table.clone();
                let keys = served.clone();
                tokio::spawn(async move {
                    if let Ok(conn) = connecting.await {
                        let _ = serve_rendezvous_query(
                            conn,
                            crate::StaticKey::new(&r_sk),
                            Some(keys),
                            table,
                        )
                        .await;
                    }
                });
            }
        });

        let ask = |sk: [u8; 32]| async move {
            probe_rendezvous_hosting(bound, &r_pk, &sk, &n_pk, std::time::Duration::from_secs(5))
                .await
        };
        assert!(
            ask(a1_sk).await.is_ok(),
            "the first authority must get an answer"
        );
        assert!(
            ask(a2_sk).await.is_ok(),
            "the second authority must get an answer"
        );
        assert!(
            ask(imp_sk).await.is_err(),
            "an unknown querier must be refused"
        );
        assert!(
            ask(a3_sk).await.is_err(),
            "a third authority is refused until its key is learned"
        );
        add_querier_key(&queriers, a3_pk);
        assert!(
            ask(a3_sk).await.is_ok(),
            "a key learned later is accepted without a restart"
        );

        handle.abort();
    }

    #[tokio::test]
    async fn a_relay_that_knows_no_authority_refuses_a_query_before_any_handshake() {
        init_crypto_provider();
        let server = build_server_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let bound = server.local_addr().unwrap();
        let (served_tx, served_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            if let Some(connecting) = server.accept().await {
                if let Ok(conn) = connecting.await {
                    let served = serve_rendezvous_query_within(
                        conn,
                        crate::StaticKey::new(&clamped(0x51)),
                        Some(querier_keys(None)),
                        crate::rendezvous::RendezvousTable::new(),
                        patient_limits().timeouts,
                    )
                    .await;
                    let _ = served_tx.send(served);
                }
            }
        });
        let client = chatty_client(RENDEZVOUS_QUERY_ALPN, keep_alive());
        let _conn = client
            .connect(bound, "gotham-relay.local")
            .unwrap()
            .await
            .unwrap();
        let served = tokio::time::timeout(std::time::Duration::from_secs(2), served_rx)
            .await
            .expect(
                "with no authority key to match, the query is refused at once, not after the \
                 handshake deadline",
            )
            .unwrap();
        assert!(matches!(served, Err(TransportError::BadHandshake)));
    }

    #[test]
    fn querier_keys_are_deduplicated_and_bounded() {
        let keys = querier_keys(None);
        add_querier_key(&keys, [1u8; 32]);
        add_querier_key(&keys, [1u8; 32]);
        assert_eq!(keys.read().unwrap().len(), 1);
        for i in 0..(MAX_QUERIER_KEYS as u8 + 4) {
            add_querier_key(&keys, [i.wrapping_add(2); 32]);
        }
        let held = keys.read().unwrap();
        assert_eq!(held.len(), MAX_QUERIER_KEYS);
        assert!(
            held.contains(&[1u8; 32]),
            "a key that arrives once the list is full pushes none out"
        );
        assert!(!held.contains(&[MAX_QUERIER_KEYS as u8 + 5; 32]));
    }

    async fn spawn_relay_with_delivery(
        sk: [u8; 32],
    ) -> (SocketAddrV4, tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let handler: DeliveryHandler = Arc::new(move |_hop, payload: Vec<u8>| {
            let _ = tx.send(payload);
        });
        let listen: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let server = build_server_endpoint(listen).unwrap();
        let bound = server.local_addr().unwrap();
        let client = build_client_endpoint().unwrap();
        let relay = Relay::new(sk, 1000, std::time::Duration::from_secs(60), 0);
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
        let v4 = match bound {
            SocketAddr::V4(v) => v,
            _ => panic!("expected v4"),
        };
        (v4, rx)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn deliver_local_hook_fires_at_last_hop() {
        init_crypto_provider();
        let mut r = rng();
        let mut sk = [0u8; 32];
        r.fill_bytes(&mut sk);
        sk[0] &= 248;
        sk[31] &= 127;
        sk[31] |= 64;

        let (addr, mut rx) = spawn_relay_with_delivery(sk).await;

        let pks = [PublicKey::from(&StaticSecret::from(sk)).to_bytes()];
        let (alphas, sub_keys) = derive_route_secrets(&mut r, &pks).unwrap();
        let records = vec![RoutingRecord {
            flag: flag::IS_LAST_HOP,
            ..RoutingRecord::default()
        }];
        let mut trailer = [0u8; TRAILER_LEN];
        r.fill_bytes(&mut trailer);
        let header = wrap_header(
            &mut r,
            mode::BALANCED,
            &alphas,
            &sub_keys,
            &records,
            trailer,
        )
        .unwrap();
        let mut packet = vec![0u8; crypto_gotham::PACKET_SIZE];
        packet[..HEADER_LEN].copy_from_slice(&header.encode());
        let marker = b"deliver-this-please";
        packet[HEADER_LEN..HEADER_LEN + marker.len()].copy_from_slice(marker);
        crypto_gotham::lioness::encrypt(&sub_keys[0].k_payload, &mut packet[HEADER_LEN..]);

        let client_ep = build_client_endpoint().unwrap();
        let conn = client_ep
            .connect(SocketAddr::V4(addr), "gotham-relay.local")
            .unwrap()
            .await
            .unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let mut client_sk = [0u8; 32];
        r.fill_bytes(&mut client_sk);
        client_sk[0] &= 248;
        client_sk[31] &= 127;
        client_sk[31] |= 64;
        let server_pk = PublicKey::from(&StaticSecret::from(sk)).to_bytes();
        let mut noise = noise_initiator_handshake(&client_sk, &server_pk, &mut send, &mut recv)
            .await
            .unwrap();
        write_noise_frame(&mut noise, &mut send, &packet)
            .await
            .unwrap();
        send.finish().ok();

        let payload = tokio::time::timeout(std::time::Duration::from_secs(3), rx.recv())
            .await
            .expect("delivery handler timed out")
            .expect("channel closed");
        assert_eq!(payload.len(), crypto_gotham::PACKET_SIZE - HEADER_LEN);
        assert_eq!(&payload[..marker.len()], marker);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn end_to_end_2hop_forward() {
        init_crypto_provider();
        let mut r = rng();

        let mut sk1 = [0u8; 32];
        let mut sk2 = [0u8; 32];
        r.fill_bytes(&mut sk1);
        r.fill_bytes(&mut sk2);
        for sk in [&mut sk1, &mut sk2] {
            sk[0] &= 248;
            sk[31] &= 127;
            sk[31] |= 64;
        }

        let (addr2, _h2) = spawn_relay(sk2).await;
        let (addr1, _h1) = spawn_relay(sk1).await;

        let packet = build_2hop_packet(&mut r, sk1, sk2, addr2);

        let client = build_client_endpoint().unwrap();
        let conn = client
            .connect(SocketAddr::V4(addr1), "gotham-relay.local")
            .unwrap()
            .await
            .unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();

        let mut client_sk = [0u8; 32];
        r.fill_bytes(&mut client_sk);
        client_sk[0] &= 248;
        client_sk[31] &= 127;
        client_sk[31] |= 64;
        let server_pk = PublicKey::from(&StaticSecret::from(sk1)).to_bytes();

        let mut noise = noise_initiator_handshake(&client_sk, &server_pk, &mut send, &mut recv)
            .await
            .unwrap();
        write_noise_frame(&mut noise, &mut send, &packet)
            .await
            .unwrap();
        send.finish().ok();

        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn noise_handshake_roundtrip() {
        init_crypto_provider();
        let mut r = rng();
        let mut server_sk = [0u8; 32];
        r.fill_bytes(&mut server_sk);
        server_sk[0] &= 248;
        server_sk[31] &= 127;
        server_sk[31] |= 64;

        let server_pk = PublicKey::from(&StaticSecret::from(server_sk)).to_bytes();

        let listen: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let server = build_server_endpoint(listen).unwrap();
        let bound = server.local_addr().unwrap();

        let server_handle = tokio::spawn(async move {
            if let Some(connecting) = server.accept().await {
                let conn = connecting.await.unwrap();
                let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                let mut noise = noise_responder_handshake(&server_sk, &mut send, &mut recv)
                    .await
                    .unwrap();
                let packet = read_noise_frame(&mut noise, &mut recv).await.unwrap();
                write_noise_frame(&mut noise, &mut send, &packet)
                    .await
                    .unwrap();
                let _ = conn.closed().await;
            }
        });

        let client = build_client_endpoint().unwrap();
        let conn = client
            .connect(bound, "gotham-relay.local")
            .unwrap()
            .await
            .unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();

        let mut client_sk = [0u8; 32];
        r.fill_bytes(&mut client_sk);
        client_sk[0] &= 248;
        client_sk[31] &= 127;
        client_sk[31] |= 64;

        let mut noise = noise_initiator_handshake(&client_sk, &server_pk, &mut send, &mut recv)
            .await
            .unwrap();

        let mut packet = vec![0u8; PACKET_SIZE];
        for (i, b) in packet.iter_mut().enumerate() {
            *b = ((i * 31) % 256) as u8;
        }
        write_noise_frame(&mut noise, &mut send, &packet)
            .await
            .unwrap();

        let echoed = read_noise_frame(&mut noise, &mut recv).await.unwrap();
        assert_eq!(echoed, packet);

        drop(send);
        drop(recv);
        drop(conn);
        drop(client);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), server_handle).await;
    }

    fn clamped(seed: u8) -> [u8; 32] {
        let mut sk = [seed; 32];
        sk[0] &= 248;
        sk[31] &= 127;
        sk[31] |= 64;
        sk
    }

    fn quick_limits() -> crate::limits::ServeLimits {
        crate::limits::ServeLimits {
            max_connections: 64,
            max_per_source: 3,
            max_per_site: 12,
            max_handshakes: 64,
            max_handshakes_per_source: 16,
            retry_above: 64,
            report_every: std::time::Duration::from_secs(60),
            timeouts: crate::limits::Timeouts {
                handshake: std::time::Duration::from_millis(500),
                idle: std::time::Duration::from_millis(500),
                request: std::time::Duration::from_secs(2),
                write: std::time::Duration::from_millis(500),
            },
        }
    }

    fn patient_limits() -> crate::limits::ServeLimits {
        crate::limits::ServeLimits {
            timeouts: crate::limits::Timeouts {
                handshake: std::time::Duration::from_secs(20),
                idle: std::time::Duration::from_secs(20),
                request: std::time::Duration::from_secs(20),
                write: std::time::Duration::from_secs(20),
            },
            ..quick_limits()
        }
    }

    async fn spawn_limited_relay(
        sk: [u8; 32],
        limits: crate::limits::ServeLimits,
        mailbox: Option<Arc<Mutex<Mailbox>>>,
    ) -> SocketAddr {
        init_crypto_provider();
        let server = build_server_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = server.local_addr().unwrap();
        let relay = Arc::new(Mutex::new(Relay::new(
            sk,
            1000,
            std::time::Duration::from_secs(60),
            0,
        )));
        let services = RelayServices {
            mailbox,
            ..RelayServices::default()
        };
        tokio::spawn(serve_endpoint_with_limits(
            server,
            crate::StaticKey::new(&sk),
            relay,
            services,
            limits,
        ));
        addr
    }

    pub(crate) fn chatty_client(alpn: &[u8], transport: quinn::TransportConfig) -> Endpoint {
        init_crypto_provider();
        let mut client_crypto = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
            .with_no_client_auth();
        client_crypto.alpn_protocols = vec![alpn.to_vec()];
        let mut config =
            ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_crypto).unwrap()));
        config.transport_config(Arc::new(transport));
        let mut endpoint = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(config);
        endpoint
    }

    fn keep_alive() -> quinn::TransportConfig {
        let mut transport = quinn::TransportConfig::default();
        transport.keep_alive_interval(Some(std::time::Duration::from_millis(100)));
        transport
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_connection_that_never_opens_a_stream_is_closed() {
        let addr = spawn_limited_relay(clamped(0x41), quick_limits(), None).await;
        let client = chatty_client(MIXNET_ALPN, keep_alive());
        let conn = client
            .connect(addr, "gotham-relay.local")
            .unwrap()
            .await
            .unwrap();
        let closed = tokio::time::timeout(std::time::Duration::from_secs(5), conn.closed()).await;
        assert!(
            closed.is_ok(),
            "a client that keeps the link alive and never opens a stream must not hold a slot"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_peer_that_falls_silent_after_the_handshake_is_dropped() {
        let sk = clamped(0x42);
        let addr = spawn_limited_relay(sk, quick_limits(), None).await;
        let client = chatty_client(MIXNET_ALPN, keep_alive());
        let conn = client
            .connect(addr, "gotham-relay.local")
            .unwrap()
            .await
            .unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let server_pk = PublicKey::from(&StaticSecret::from(sk)).to_bytes();
        let _noise = noise_initiator_handshake(&clamped(0x43), &server_pk, &mut send, &mut recv)
            .await
            .unwrap();
        let closed = tokio::time::timeout(std::time::Duration::from_secs(5), conn.closed()).await;
        assert!(
            closed.is_ok(),
            "a peer that sends no frame after the handshake must be let go"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn one_source_cannot_take_every_connection_slot() {
        let addr = spawn_limited_relay(clamped(0x44), patient_limits(), None).await;
        let client = chatty_client(MIXNET_ALPN, keep_alive());
        let mut held = Vec::new();
        for _ in 0..3 {
            held.push(
                client
                    .connect(addr, "gotham-relay.local")
                    .unwrap()
                    .await
                    .unwrap(),
            );
        }
        let fourth = client.connect(addr, "gotham-relay.local").unwrap().await;
        let turned_away = match fourth {
            Err(_) => true,
            Ok(conn) => tokio::time::timeout(std::time::Duration::from_secs(3), conn.closed())
                .await
                .is_ok(),
        };
        assert!(
            turned_away,
            "a fourth connection from one address must be refused"
        );
        for conn in &held {
            assert!(
                conn.close_reason().is_none(),
                "the connections already admitted are left alone"
            );
        }
    }

    #[derive(Clone, Default)]
    struct LogSink(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for LogSink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogSink {
        type Writer = LogSink;

        fn make_writer(&'a self) -> LogSink {
            self.clone()
        }
    }

    fn traces_of(value: &[u8]) -> Vec<String> {
        use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
        use base64::Engine;
        vec![
            hex::encode(value),
            hex::encode_upper(value),
            STANDARD_NO_PAD.encode(value),
            URL_SAFE_NO_PAD.encode(value),
            format!("{value:?}")
                .trim_matches(|c| c == '[' || c == ']')
                .to_string(),
        ]
    }

    #[tokio::test(flavor = "current_thread")]
    async fn at_the_default_level_no_line_names_an_address_a_mailbox_or_a_key() {
        init_crypto_provider();
        let sink = LogSink::default();
        let _logs = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_writer(sink.clone())
                .with_ansi(false)
                .with_env_filter(tracing_subscriber::EnvFilter::new("info"))
                .finish(),
        );
        let mut rng = rng();
        let r_sk = clamped(0x61);
        let r_pk = PublicKey::from(&StaticSecret::from(r_sk)).to_bytes();
        let n_sk = clamped(0x62);
        let n_pk = PublicKey::from(&StaticSecret::from(n_sk)).to_bytes();
        let user_sk = clamped(0x63);
        let user_pk = PublicKey::from(&StaticSecret::from(user_sk)).to_bytes();
        let querier_sk = clamped(0x64);
        let querier_pk = PublicKey::from(&StaticSecret::from(querier_sk)).to_bytes();
        let id = crypto_gotham::mailbox::mailbox_id_for(&user_pk);

        let server = build_server_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let r_addr = server.local_addr().unwrap();
        tokio::spawn(serve_endpoint_with_services(
            server,
            crate::StaticKey::new(&r_sk),
            Relay::new(r_sk, 100_000, std::time::Duration::from_secs(60), 0),
            None,
            Some(mailbox_with_a_share_of(8)),
            None,
            Some(querier_keys(Some(querier_pk))),
        ));

        let client = crate::MailboxClient::new(&mut rng).unwrap();
        let sealed = vec![7u8; crypto_gotham::sealed::MIN_ENVELOPE_LEN];
        client
            .deposit(r_addr, &r_pk, id, sealed.clone(), 3600)
            .await
            .unwrap();
        let got = client.fetch_all(r_addr, &r_pk, id, &user_sk).await.unwrap();
        assert_eq!(got.len(), 1);
        assert!(client.fetch_all(r_addr, &r_pk, id, &n_sk).await.is_err());

        let framed = framed_deposit(&mut rng, r_pk, id);
        let packet = one_hop_packet(&mut rng, r_pk, &framed);
        let sender = build_client_endpoint().unwrap();
        forward_packet(&sender, r_addr, &r_pk, &clamped(0x65), &packet)
            .await
            .unwrap();

        tokio::spawn(run_rendezvous_relay(
            r_addr,
            r_pk,
            crate::StaticKey::new(&n_sk),
            Relay::new(n_sk, 100_000, std::time::Duration::from_secs(60), 0),
            None,
        ));
        let mut hosted = false;
        for _ in 0..100 {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let wait = std::time::Duration::from_secs(2);
            if probe_rendezvous_hosting(r_addr, &r_pk, &querier_sk, &n_pk, wait)
                .await
                .is_ok_and(|yes| yes)
            {
                hosted = true;
                break;
            }
        }
        assert!(hosted, "the rendezvous never happened");
        assert!(probe_rendezvous_hosting(
            r_addr,
            &r_pk,
            &n_sk,
            &n_pk,
            std::time::Duration::from_secs(2)
        )
        .await
        .is_err());
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;

        let logged = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        assert!(
            logged.contains("rendezvous tunnel up"),
            "nothing was captured: {logged}"
        );
        assert!(!logged.contains("127.0.0.1"), "an address: {logged}");
        for value in [id, user_pk, n_pk, querier_pk] {
            for trace in traces_of(&value) {
                assert!(!logged.contains(&trace), "{trace} in: {logged}");
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn connections_turned_away_for_a_cap_are_reported_in_aggregate_and_never_by_address() {
        let sink = LogSink::default();
        let _logs = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_writer(sink.clone())
                .with_ansi(false)
                .with_max_level(tracing::Level::WARN)
                .finish(),
        );
        let limits = crate::limits::ServeLimits {
            report_every: std::time::Duration::from_millis(200),
            ..patient_limits()
        };
        let addr = spawn_limited_relay(clamped(0x4d), limits, None).await;
        let client = chatty_client(MIXNET_ALPN, keep_alive());
        let mut held = Vec::new();
        for _ in 0..3 {
            held.push(
                client
                    .connect(addr, "gotham-relay.local")
                    .unwrap()
                    .await
                    .unwrap(),
            );
        }
        for _ in 0..2 {
            let turned_away = client.connect(addr, "gotham-relay.local").unwrap().await;
            if let Ok(conn) = turned_away {
                let _ =
                    tokio::time::timeout(std::time::Duration::from_secs(3), conn.closed()).await;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(700)).await;
        let log = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        assert!(
            log.contains("WARN") && log.contains("over_source=2"),
            "an operator is told that two connections were refused for the per-address cap, \
             got: {log:?}"
        );
        assert!(
            !log.contains("127.0.0.1"),
            "and the relay does not write who they were: {log:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_relay_grants_one_stream_per_connection_and_no_other() {
        let addr = spawn_limited_relay(clamped(0x45), patient_limits(), None).await;
        let client = chatty_client(MIXNET_ALPN, keep_alive());
        let conn = client
            .connect(addr, "gotham-relay.local")
            .unwrap()
            .await
            .unwrap();
        let uni =
            tokio::time::timeout(std::time::Duration::from_millis(700), conn.open_uni()).await;
        assert!(
            uni.is_err(),
            "no unidirectional stream may be opened: the relay never reads one"
        );
        let _first = conn.open_bi().await.unwrap();
        let second =
            tokio::time::timeout(std::time::Duration::from_millis(700), conn.open_bi()).await;
        assert!(
            second.is_err(),
            "a second bidirectional stream would only be buffered, never read"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_mailbox_request_larger_than_any_deposit_is_refused_unread() {
        let sk = clamped(0x46);
        let store = Arc::new(Mutex::new(Mailbox::with_defaults()));
        let addr = spawn_limited_relay(sk, patient_limits(), Some(store)).await;
        let client = chatty_client(MAILBOX_ALPN, keep_alive());
        let conn = client
            .connect(addr, "gotham-relay.local")
            .unwrap()
            .await
            .unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let server_pk = PublicKey::from(&StaticSecret::from(sk)).to_bytes();
        let (mut noise, _) =
            noise_initiator_handshake_bound(&clamped(0x47), &server_pk, &mut send, &mut recv)
                .await
                .unwrap();
        let announced = (1024u32 * 1024).to_be_bytes();
        write_one_noise_msg(&mut noise, &mut send, &announced)
            .await
            .unwrap();
        let closed = tokio::time::timeout(std::time::Duration::from_secs(3), conn.closed()).await;
        assert!(
            closed.is_ok(),
            "a deposit is at most a few dozen KiB; a megabyte request is refused before it is read"
        );
    }

    pub(crate) async fn spawn_silent_peer(
        sk: [u8; 32],
        transport: Option<quinn::TransportConfig>,
    ) -> SocketAddr {
        init_crypto_provider();
        let server = build_server_endpoint_with(
            "127.0.0.1:0".parse().unwrap(),
            transport.unwrap_or_else(server_transport),
        )
        .unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let kept = Arc::new(std::sync::Mutex::new(Vec::new()));
            while let Some(incoming) = server.accept().await {
                let kept = Arc::clone(&kept);
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else { return };
                    let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                        return;
                    };
                    if noise_responder_handshake(&sk, &mut send, &mut recv)
                        .await
                        .is_ok()
                    {
                        kept.lock().unwrap().push((conn, send, recv));
                    }
                });
            }
        });
        addr
    }

    fn shut_window() -> quinn::TransportConfig {
        let mut shut = quinn::TransportConfig::default();
        shut.stream_receive_window(quinn::VarInt::from_u32(1024));
        shut
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn forwarding_to_a_peer_that_never_reads_gives_up() {
        let sk = clamped(0x48);
        let addr = spawn_silent_peer(sk, Some(shut_window())).await;
        let pk = PublicKey::from(&StaticSecret::from(sk)).to_bytes();
        let client = build_client_endpoint().unwrap();
        let packet = vec![0u8; PACKET_SIZE];
        let outcome = tokio::time::timeout(
            std::time::Duration::from_secs(8),
            forward_packet_within(
                &client,
                addr,
                &pk,
                &clamped(0x49),
                &packet,
                std::time::Duration::from_millis(500),
            ),
        )
        .await;
        assert!(
            matches!(outcome, Ok(Err(_))),
            "a forward to a hop that never reads must fail on its own, got {outcome:?}"
        );
    }

    pub(super) fn one_hop_packet(
        rng: &mut ChaCha20Rng,
        host_pk: [u8; 32],
        payload: &[u8],
    ) -> Vec<u8> {
        let (alphas, sub_keys) = derive_route_secrets(rng, &[host_pk]).unwrap();
        let records = vec![RoutingRecord {
            flag: flag::IS_LAST_HOP,
            delay_micros: 1,
            ..RoutingRecord::default()
        }];
        let mut trailer = [0u8; TRAILER_LEN];
        rng.fill_bytes(&mut trailer);
        let header =
            wrap_header(rng, mode::BALANCED, &alphas, &sub_keys, &records, trailer).unwrap();
        let mut packet = vec![0u8; PACKET_SIZE];
        packet[..HEADER_LEN].copy_from_slice(&header.encode());
        packet[HEADER_LEN..HEADER_LEN + payload.len()].copy_from_slice(payload);
        for sub in sub_keys.iter().rev() {
            crypto_gotham::lioness::encrypt(&sub.k_payload, &mut packet[HEADER_LEN..]);
        }
        packet
    }

    async fn spawn_mailbox_host(sk: [u8; 32], mailbox: Arc<Mutex<Mailbox>>) -> SocketAddr {
        let server = build_server_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let bound = server.local_addr().unwrap();
        let handler = make_mailbox_service_handler(sk, mailbox).unwrap();
        let relay = Arc::new(Mutex::new(Relay::new(
            sk,
            1000,
            std::time::Duration::from_secs(60),
            0,
        )));
        let pool = Arc::new(ConnectionPool::new(
            build_client_endpoint().unwrap(),
            crate::StaticKey::new(&sk),
        ));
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
        bound
    }

    fn framed_deposit(
        rng: &mut ChaCha20Rng,
        host_pk: [u8; 32],
        id: crypto_gotham::mailbox::MailboxId,
    ) -> Vec<u8> {
        let request = MailboxRequest::Deposit {
            id,
            sealed: vec![7u8; crypto_gotham::sealed::MIN_ENVELOPE_LEN],
            ttl_secs: 3600,
        }
        .to_bytes()
        .unwrap();
        crate::client::GothamClient::seal_and_frame(rng, &host_pk, &[9u8; 32], &request).unwrap()
    }

    async fn total_once_settled(mailbox: &Arc<Mutex<Mailbox>>) -> usize {
        let mut last = usize::MAX;
        for _ in 0..20 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            let now = mailbox.lock().await.total();
            if now == last {
                return now;
            }
            last = now;
        }
        last
    }

    fn mailbox_with_a_share_of(entries: usize) -> Arc<Mutex<Mailbox>> {
        Arc::new(Mutex::new(Mailbox::new(
            crypto_gotham::mailbox::MailboxPolicy {
                max_entries_per_source: entries,
                ..crypto_gotham::mailbox::MailboxPolicy::default()
            },
        )))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_mixnet_deposit_is_charged_to_the_address_that_delivered_it() {
        init_crypto_provider();
        let mut rng = rng();
        let host_sk = clamped(0x50);
        let host_pk = PublicKey::from(&StaticSecret::from(host_sk)).to_bytes();
        let mailbox = mailbox_with_a_share_of(2);
        let host = spawn_mailbox_host(host_sk, Arc::clone(&mailbox)).await;

        let flooder = build_client_endpoint().unwrap();
        for n in 0..6u8 {
            let framed = framed_deposit(&mut rng, host_pk, [n; 32]);
            let packet = one_hop_packet(&mut rng, host_pk, &framed);
            forward_packet(&flooder, host, &host_pk, &clamped(0x51), &packet)
                .await
                .unwrap();
        }
        assert_eq!(
            total_once_settled(&mailbox).await,
            2,
            "an address that delivers deposits holds the share of one sender"
        );
        assert_eq!(
            mailbox.lock().await.deposit_from(
                Depositor::Direct("127.0.0.1".parse().unwrap()),
                [20; 32],
                vec![1u8; crypto_gotham::sealed::MIN_ENVELOPE_LEN],
                now_unix(),
                3600,
            ),
            Err(crypto_gotham::mailbox::DepositError::QuotaExceeded),
            "and depositing directly as well buys it no second share"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_host_that_keeps_mail_gives_an_address_it_never_dialled_the_strangers_part() {
        init_crypto_provider();
        let mut rng = rng();
        let host_sk = clamped(0x50);
        let host_pk = PublicKey::from(&StaticSecret::from(host_sk)).to_bytes();
        let mailbox = Arc::new(Mutex::new(Mailbox::new(
            crypto_gotham::mailbox::MailboxPolicy {
                keep_waiting_mail: true,
                max_total_msgs: 16,
                ..crypto_gotham::mailbox::MailboxPolicy::default()
            },
        )));
        let next_hops = Arc::new(NextHops::public_only());
        let handler = make_mailbox_service_handler_within(
            host_sk,
            Arc::clone(&mailbox),
            false,
            Arc::clone(&next_hops),
        )
        .unwrap();

        let stranger: IpAddr = "203.0.113.9".parse().unwrap();
        for n in 0..10u8 {
            handler(Some(stranger), framed_deposit(&mut rng, host_pk, [n; 32]));
        }
        assert_eq!(total_once_settled(&mailbox).await, 2);

        let relay: SocketAddr = "93.184.216.34:443".parse().unwrap();
        next_hops.handshaken(relay, None);
        for n in 10..20u8 {
            handler(Some(relay.ip()), framed_deposit(&mut rng, host_pk, [n; 32]));
        }
        assert_eq!(total_once_settled(&mailbox).await, 6);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_hop_whose_share_is_full_of_junk_still_delivers_the_next_honest_deposit() {
        init_crypto_provider();
        let mut rng = rng();
        let host_sk = clamped(0x50);
        let host_pk = PublicKey::from(&StaticSecret::from(host_sk)).to_bytes();
        let mailbox = mailbox_with_a_share_of(2);
        let handler = make_mailbox_service_handler(host_sk, Arc::clone(&mailbox)).unwrap();

        let hop: IpAddr = "203.0.113.9".parse().unwrap();
        for n in 0..2u8 {
            handler(Some(hop), framed_deposit(&mut rng, host_pk, [n; 32]));
        }
        assert_eq!(total_once_settled(&mailbox).await, 2);

        handler(Some(hop), framed_deposit(&mut rng, host_pk, [77; 32]));
        assert_eq!(total_once_settled(&mailbox).await, 2);
        let mailbox = mailbox.lock().await;
        assert_eq!(
            mailbox.pending(&[77; 32], now_unix()),
            1,
            "a share filled with mail nobody fetches must not turn the hop's next sender away"
        );
        assert_eq!(mailbox.pending(&[0; 32], now_unix()), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mixnet_deposits_delivered_by_different_hops_do_not_share_a_bucket() {
        init_crypto_provider();
        let mut rng = rng();
        let host_sk = clamped(0x50);
        let host_pk = PublicKey::from(&StaticSecret::from(host_sk)).to_bytes();
        let mailbox = mailbox_with_a_share_of(2);
        let handler = make_mailbox_service_handler(host_sk, Arc::clone(&mailbox)).unwrap();

        let flooder: IpAddr = "203.0.113.9".parse().unwrap();
        for n in 0..6u8 {
            handler(Some(flooder), framed_deposit(&mut rng, host_pk, [n; 32]));
        }
        assert_eq!(total_once_settled(&mailbox).await, 2);

        let other: IpAddr = "198.51.100.4".parse().unwrap();
        handler(Some(other), framed_deposit(&mut rng, host_pk, [40; 32]));
        assert_eq!(
            total_once_settled(&mailbox).await,
            3,
            "another hop's deposit is still accepted"
        );

        handler(None, framed_deposit(&mut rng, host_pk, [41; 32]));
        assert_eq!(
            total_once_settled(&mailbox).await,
            4,
            "so is one that came through a tunnel with no address"
        );
    }
}
