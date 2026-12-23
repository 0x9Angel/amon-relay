// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
// Copyright (C) 2026 0x9Angel.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crypto_gotham::directory::RelayTier;
use crypto_gotham::enroll::RelayEnrollment;
use tracing::{info, warn};

#[derive(Debug, Clone)]
pub struct EnrollConfig {
    pub authority_url: String,
    pub extra_authority_urls: Vec<String>,
    pub advertise_addr: String,
    pub kem_pubkey_hex: String,
    pub tier: RelayTier,
    pub token: Option<String>,
    pub country: Option<String>,
    pub operator: Option<String>,
    pub heartbeat: Duration,
    pub rendezvous: Option<String>,
    pub rendezvous_capable: bool,
    pub mailbox: bool,
    pub relay_sk: [u8; 32],
    pub authority_pop_pk: Option<[u8; 32]>,
    pub pop_key_sink: Option<crate::transport::QuerierKeys>,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1)
}

async fn fetch_authority_pop_pk(client: &reqwest::Client, authority_url: &str) -> Option<[u8; 32]> {
    let url = format!("{}/pop", authority_url.trim_end_matches('/'));
    let resp = client.get(&url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body = resp.text().await.ok()?;
    let bytes = hex::decode(body.trim()).ok()?;
    let key = <[u8; 32]>::try_from(bytes).ok()?;
    info!("enroll: auto-provisioned authority PoP key from /pop");
    Some(key)
}

struct AuthorityTarget {
    base_url: String,
    enroll_url: String,
    pop_pk: Option<[u8; 32]>,
    pinned: bool,
    position: usize,
}

fn names_a_secret_or_a_place(word: &str) -> bool {
    let bare = word.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '[' && c != ']');
    bare.parse::<std::net::IpAddr>().is_ok()
        || bare.parse::<std::net::SocketAddr>().is_ok()
        || bare
            .trim_matches(|c| c == '[' || c == ']')
            .parse::<std::net::IpAddr>()
            .is_ok()
        || word.contains("://")
        || word
            .split(|c: char| !(c.is_ascii_alphanumeric() || "+/=_-".contains(c)))
            .any(|run| run.len() >= 32 && run.bytes().any(|b| b.is_ascii_digit()))
}

fn scrub(body: &str) -> String {
    body.split_whitespace()
        .take(40)
        .map(|word| {
            if names_a_secret_or_a_place(word) {
                "[removed]"
            } else {
                word
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn base_enrollment(cfg: &EnrollConfig, seq: u64, epoch: u64) -> RelayEnrollment {
    let advertise = if cfg.rendezvous.is_some() {
        String::new()
    } else {
        cfg.advertise_addr.clone()
    };
    let mut e = RelayEnrollment::new(
        cfg.kem_pubkey_hex.clone(),
        advertise,
        cfg.tier,
        cfg.country.clone(),
        cfg.operator.clone(),
        seq,
    )
    .with_attest_epoch(epoch);
    if let Some(r) = &cfg.rendezvous {
        e = e.with_rendezvous(r.clone());
    }
    if cfg.rendezvous_capable {
        e = e.with_rendezvous_capable(true);
    }
    if cfg.mailbox {
        e = e.with_mailbox(true);
    }
    e
}

fn attach_pop_proof(
    e: RelayEnrollment,
    cfg: &EnrollConfig,
    pop_pk: [u8; 32],
    _seq: u64,
) -> RelayEnrollment {
    if hex::decode(&cfg.kem_pubkey_hex)
        .ok()
        .and_then(|v| <[u8; 32]>::try_from(v).ok())
        .is_none()
    {
        warn!("enroll: own kem_pubkey_hex malformed; cannot build PoP proof");
        return e;
    }
    let shared = x25519_dalek::StaticSecret::from(cfg.relay_sk)
        .diffie_hellman(&x25519_dalek::PublicKey::from(pop_pk));
    let tag = RelayEnrollment::pop_tag_v2(shared.as_bytes(), &e.binding_hash());
    e.with_pop_proof(hex::encode(tag))
}

pub async fn run_enrollment_loop(cfg: EnrollConfig) {
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            warn!(error = %e, "enroll: cannot build HTTP client; auto-enroll disabled");
            return;
        }
    };

    let mut targets: Vec<AuthorityTarget> = Vec::with_capacity(1 + cfg.extra_authority_urls.len());
    let primary = cfg.authority_url.trim_end_matches('/').to_string();
    targets.push(AuthorityTarget {
        enroll_url: format!("{primary}/enroll"),
        base_url: primary,
        pop_pk: cfg.authority_pop_pk,
        pinned: cfg.authority_pop_pk.is_some(),
        position: 1,
    });
    for url in &cfg.extra_authority_urls {
        let base = url.trim_end_matches('/').to_string();
        targets.push(AuthorityTarget {
            enroll_url: format!("{base}/enroll"),
            base_url: base,
            pop_pk: None,
            pinned: false,
            position: targets.len() + 1,
        });
    }
    if targets.len() > 1 {
        info!(
            authorities = targets.len(),
            "k-of-n enrollment: announcing to multiple directory authorities so a quorum can admit this relay"
        );
    }

    let mut seq: u64 = now_unix();

    if cfg.rendezvous.is_some() {
        tokio::time::sleep(Duration::from_secs(3)).await;
    }

    let mut settled = false;
    const FIRST_ENROLL_RETRY: Duration = Duration::from_secs(5);
    const FIRST_ENROLL_RETRY_MAX: Duration = Duration::from_secs(60);
    let mut retry = FIRST_ENROLL_RETRY;

    loop {
        let round_started = tokio::time::Instant::now();
        let epoch = crypto_gotham::enroll::current_attest_epoch(now_unix());
        let base = base_enrollment(&cfg, seq, epoch);
        let mut pending: Vec<usize> = (0..targets.len()).collect();

        loop {
            let mut busy = Vec::new();
            for i in pending {
                match enroll_once(&client, &cfg, &mut targets[i], &base, seq).await {
                    Outcome::Enrolled => settled = true,
                    Outcome::Busy => busy.push(i),
                    Outcome::Refused => {}
                }
            }
            let wait = busy_retry_after(cfg.heartbeat);
            if busy.is_empty() || !settled || round_started.elapsed() + wait >= cfg.heartbeat {
                break;
            }
            info!(
                authorities = busy.len(),
                "enroll: an authority was busy (no liveness probe free, or rate limited); asking again before the next heartbeat"
            );
            tokio::time::sleep(wait).await;
            pending = busy;
        }

        seq = seq.saturating_add(1);
        if settled {
            tokio::time::sleep(cfg.heartbeat.saturating_sub(round_started.elapsed())).await;
        } else {
            tokio::time::sleep(retry).await;
            retry = (retry * 2).min(FIRST_ENROLL_RETRY_MAX);
        }
    }
}

enum Outcome {
    Enrolled,
    Busy,
    Refused,
}

fn busy_retry_after(heartbeat: Duration) -> Duration {
    use rand::Rng;
    let base = (heartbeat / 10).clamp(Duration::from_secs(5), Duration::from_secs(30));
    base + Duration::from_millis(rand::thread_rng().gen_range(0..5_000))
}

async fn enroll_once(
    client: &reqwest::Client,
    cfg: &EnrollConfig,
    t: &mut AuthorityTarget,
    base: &RelayEnrollment,
    seq: u64,
) -> Outcome {
    if t.pop_pk.is_none() {
        t.pop_pk = fetch_authority_pop_pk(client, &t.base_url).await;
    }
    if let (Some(pk), Some(sink)) = (t.pop_pk, cfg.pop_key_sink.as_ref()) {
        crate::transport::add_querier_key(sink, pk);
    }

    let enrollment = match t.pop_pk {
        Some(pk) => attach_pop_proof(base.clone(), cfg, pk, seq),
        None => {
            warn!(
                authority = t.position,
                "enroll: no authority PoP key yet (pin --authority-pop-key or wait for /pop) — the authority requires a possession proof and will reject until then"
            );
            base.clone()
        }
    };

    let mut req = client.post(&t.enroll_url).json(&enrollment);
    if let Some(tok) = &cfg.token {
        req = req.header(
            reqwest::header::AUTHORIZATION,
            enrollment.token_proof_header(tok),
        );
    }
    match req.send().await {
        Ok(resp) if resp.status().is_success() => {
            info!(
                seq,
                authority = t.position,
                "enrolled with directory authority"
            );
            Outcome::Enrolled
        }
        Ok(resp) => {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            if !t.pinned && body.contains("possession proof") {
                warn!(authority = t.position, "enroll: possession proof rejected; will re-fetch the auto-provisioned PoP key next tick");
                t.pop_pk = None;
            }
            warn!(%status, authority = t.position, body = %scrub(&body), "enroll rejected by authority (will retry)");
            if status == reqwest::StatusCode::SERVICE_UNAVAILABLE
                || status == reqwest::StatusCode::TOO_MANY_REQUESTS
            {
                Outcome::Busy
            } else {
                Outcome::Refused
            }
        }
        Err(e) => {
            warn!(error = %e.without_url(), authority = t.position, "enroll request failed (will retry)");
            Outcome::Refused
        }
    }
}

pub fn parse_tier(s: &str) -> Result<RelayTier, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "entry" => Ok(RelayTier::Entry),
        "mix" | "" => Ok(RelayTier::Mix),
        "exit" => Ok(RelayTier::Exit),
        other => Err(format!("unknown tier `{other}` — use entry|mix|exit")),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_refusal_from_an_authority_is_logged_without_its_addresses_or_keys() {
        let key = "ab12".repeat(16);
        let said = format!(
            "rejected: probe of 203.0.113.7:9102 and [2001:db8::1]:443 via http://198.51.100.2/x for {key} failed"
        );
        let kept = super::scrub(&said);
        for gone in ["203.0.113.7", "2001:db8", "198.51.100.2", key.as_str()] {
            assert!(!kept.contains(gone), "{gone} in: {kept}");
        }
        assert!(kept.starts_with("rejected: probe of"), "{kept}");
        assert!(kept.ends_with("failed"), "{kept}");
    }

    use super::*;

    #[test]
    fn parse_tier_maps_known_values() {
        assert_eq!(parse_tier("entry").unwrap(), RelayTier::Entry);
        assert_eq!(parse_tier("MIX").unwrap(), RelayTier::Mix);
        assert_eq!(parse_tier("").unwrap(), RelayTier::Mix);
        assert_eq!(parse_tier(" exit ").unwrap(), RelayTier::Exit);
        assert!(parse_tier("all").is_err());
    }

    fn cfg_for(kem_hex: String, extra: Vec<String>) -> EnrollConfig {
        EnrollConfig {
            authority_url: "http://a1:8443".into(),
            extra_authority_urls: extra,
            advertise_addr: "203.0.113.7:443".into(),
            kem_pubkey_hex: kem_hex,
            tier: RelayTier::Mix,
            token: None,
            country: None,
            operator: Some("op".into()),
            heartbeat: Duration::from_secs(60),
            rendezvous: None,
            rendezvous_capable: false,
            mailbox: false,
            relay_sk: [9u8; 32],
            authority_pop_pk: None,
            pop_key_sink: None,
        }
    }

    #[test]
    fn base_enrollment_carries_the_shared_admission_epoch() {
        let kem = hex::encode([3u8; 32]);
        let cfg = cfg_for(
            kem.clone(),
            vec!["http://a2:8443".into(), "http://a3:8443".into()],
        );
        let e = base_enrollment(&cfg, 42, 1_700_000_000);
        assert_eq!(
            e.attest_epoch,
            Some(1_700_000_000),
            "epoch is threaded onto the enrollment"
        );
        assert_eq!(e.seq, 42);
        assert_eq!(e.operator.as_deref(), Some("op"));
        assert!(e.pop_proof.is_none());
    }

    struct FakeAuthority {
        url: String,
        enrollments: std::sync::Arc<std::sync::Mutex<Vec<(tokio::time::Instant, String)>>>,
    }

    async fn read_request(sock: &mut tokio::net::TcpStream) -> Vec<u8> {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = sock.read(&mut chunk).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                continue;
            };
            let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
            let len = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if buf.len() >= end + 4 + len {
                break;
            }
        }
        buf
    }

    async fn fake_authority(enroll_statuses: Vec<u16>) -> FakeAuthority {
        fake_authority_serving_pop(enroll_statuses, None).await
    }

    async fn fake_authority_serving_pop(
        enroll_statuses: Vec<u16>,
        pop_pk: Option<[u8; 32]>,
    ) -> FakeAuthority {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let enrollments = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = std::sync::Arc::clone(&enrollments);
        tokio::spawn(async move {
            let mut statuses = enroll_statuses.into_iter();
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let raw = read_request(&mut sock).await;
                let text = String::from_utf8_lossy(&raw).to_string();
                let (status, body) = if text.starts_with("POST /enroll ") {
                    seen.lock()
                        .unwrap()
                        .push((tokio::time::Instant::now(), text));
                    (statuses.next().unwrap_or(200), "{}".to_string())
                } else if let (true, Some(pk)) = (text.starts_with("GET /pop "), pop_pk) {
                    (200, hex::encode(pk))
                } else {
                    (404, "{}".to_string())
                };
                let reply = format!(
                    "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(reply.as_bytes()).await;
            }
        });
        FakeAuthority { url, enrollments }
    }

    fn expected_token_mac(token: &str, e: &RelayEnrollment) -> String {
        let key = blake3::derive_key("gotham-enroll-token-mac-v1", token.as_bytes());
        hex::encode(blake3::keyed_hash(&key, &e.binding_hash()).as_bytes())
    }

    #[tokio::test]
    async fn the_enrollment_token_never_travels_in_clear() {
        use x25519_dalek::{PublicKey, StaticSecret};
        let token = "super-secret-token-0123456789abcdef";
        let authority = fake_authority(vec![200]).await;
        let kem = hex::encode(PublicKey::from(&StaticSecret::from([9u8; 32])).to_bytes());
        let mut cfg = cfg_for(kem, vec![]);
        cfg.authority_url = authority.url.clone();
        cfg.token = Some(token.to_string());
        cfg.authority_pop_pk = Some(PublicKey::from(&StaticSecret::from([1u8; 32])).to_bytes());
        let enrolling = tokio::spawn(run_enrollment_loop(cfg));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let text = loop {
            if let Some((_, text)) = authority.enrollments.lock().unwrap().first() {
                break text.clone();
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the relay never enrolled"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        enrolling.abort();
        assert!(
            !text.contains(token),
            "anyone on the path reads the network's enrollment token:\n{text}"
        );
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        let proof = head
            .lines()
            .find_map(|l| l.strip_prefix("authorization: "))
            .expect("the enrollment carries a proof of the token");
        let sent: RelayEnrollment = serde_json::from_str(body).unwrap();
        assert_eq!(
            proof,
            format!("Gotham-Enroll-MAC {}", expected_token_mac(token, &sent)),
            "a MAC of this very enrollment, keyed with the token"
        );
    }

    #[tokio::test]
    async fn a_rendezvous_point_accepts_the_query_key_of_every_authority_it_enrolls_with() {
        use x25519_dalek::{PublicKey, StaticSecret};
        let pop: Vec<[u8; 32]> = (1u8..=3)
            .map(|i| PublicKey::from(&StaticSecret::from([i; 32])).to_bytes())
            .collect();
        let a1 = fake_authority_serving_pop(vec![], Some(pop[0])).await;
        let a2 = fake_authority_serving_pop(vec![], Some(pop[1])).await;
        let a3 = fake_authority_serving_pop(vec![], Some(pop[2])).await;
        let kem = hex::encode(PublicKey::from(&StaticSecret::from([9u8; 32])).to_bytes());
        let mut cfg = cfg_for(kem, vec![a2.url.clone(), a3.url.clone()]);
        cfg.authority_url = a1.url.clone();
        cfg.rendezvous_capable = true;
        let queriers = crate::transport::querier_keys(None);
        cfg.pop_key_sink = Some(queriers.clone());
        let enrolling = tokio::spawn(run_enrollment_loop(cfg));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while a3.enrollments.lock().unwrap().is_empty() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the relay never enrolled with the third authority"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        enrolling.abort();
        assert_eq!(
            *queriers.read().unwrap(),
            pop,
            "a rendezvous point answers an authority only once it holds the key that \
             authority publishes at /pop and queries with"
        );
    }

    #[tokio::test]
    async fn a_heartbeat_refused_for_want_of_probes_is_retried_before_the_next_one() {
        retried_before_the_next_heartbeat(503).await;
    }

    #[tokio::test]
    async fn a_heartbeat_refused_by_the_rate_limit_is_retried_before_the_next_one() {
        retried_before_the_next_heartbeat(429).await;
    }

    async fn retried_before_the_next_heartbeat(refusal: u16) {
        let accepting = fake_authority(vec![]).await;
        let busy = fake_authority(vec![refusal]).await;
        let mut cfg = cfg_for(hex::encode([4u8; 32]), vec![busy.url.clone()]);
        cfg.authority_url = accepting.url.clone();
        cfg.heartbeat = Duration::from_secs(50);
        let enrolling = tokio::spawn(run_enrollment_loop(cfg));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(25);
        let attempts = loop {
            let attempts: Vec<tokio::time::Instant> = busy
                .enrollments
                .lock()
                .unwrap()
                .iter()
                .map(|(at, _)| *at)
                .collect();
            if attempts.len() >= 2 || tokio::time::Instant::now() > deadline {
                break attempts;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        enrolling.abort();
        assert_eq!(
            attempts.len(),
            2,
            "an authority answered {refusal}, and the relay waited for its next \
             heartbeat: with 300 s heartbeats and saturated probes, or a neighbour \
             spending the rate budget of a shared address, a relay falls out of the \
             directory after 1800 s"
        );
        assert!(attempts[1] - attempts[0] < Duration::from_secs(25));
        assert_eq!(
            accepting.enrollments.lock().unwrap().len(),
            1,
            "the authority that accepted is not asked again before the heartbeat"
        );
    }

    #[test]
    fn pop_proof_is_authority_specific_but_epoch_is_shared() {
        use x25519_dalek::{PublicKey, StaticSecret};
        let kem = hex::encode(PublicKey::from(&StaticSecret::from([9u8; 32])).to_bytes());
        let cfg = cfg_for(kem, vec![]);
        let base = base_enrollment(&cfg, 7, 1_700_000_000);
        let pk_a = PublicKey::from(&StaticSecret::from([1u8; 32])).to_bytes();
        let pk_b = PublicKey::from(&StaticSecret::from([2u8; 32])).to_bytes();
        let ea = attach_pop_proof(base.clone(), &cfg, pk_a, 7);
        let eb = attach_pop_proof(base.clone(), &cfg, pk_b, 7);
        assert!(ea.pop_proof.is_some() && eb.pop_proof.is_some());
        assert_ne!(
            ea.pop_proof, eb.pop_proof,
            "different authorities → different proofs"
        );
        assert_eq!(
            ea.attest_epoch, eb.attest_epoch,
            "same admission epoch to both"
        );
    }
}
