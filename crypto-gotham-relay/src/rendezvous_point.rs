// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
// Copyright (C) 2026 0x9Angel.

use std::net::SocketAddr;
use std::time::Duration;

use crypto_gotham::directory::SignedDirectory;
use crypto_gotham::enroll::is_public_address;
use ed25519_dalek::VerifyingKey;

const MAX_DIRECTORY_BYTES: usize = 8 * 1024 * 1024;
const FETCH_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone)]
pub struct PinnedAuthority {
    pub url: String,
    pub key: VerifyingKey,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RendezvousPoint {
    pub kem_pubkey_hex: String,
    pub addr: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PickError {
    BadAuthority(String),
    BadQuorum { quorum: usize, authorities: usize },
    NoneVerified,
    NoRendezvousPoint { verified: usize, quorum: usize },
}

impl std::fmt::Display for PickError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PickError::BadAuthority(why) => write!(f, "{why}"),
            PickError::BadQuorum {
                quorum,
                authorities,
            } => write!(
                f,
                "quorum {quorum} cannot be met by {authorities} pinned authorities"
            ),
            PickError::NoneVerified => write!(
                f,
                "no pinned authority answered with a directory its pinned key signed"
            ),
            PickError::NoRendezvousPoint { verified, quorum } => write!(
                f,
                "no rendezvous-capable relay is listed at the same public address by {quorum} \
                 of the {verified} authorities whose signed directory was read"
            ),
        }
    }
}

impl std::error::Error for PickError {}

pub fn parse_pinned(spec: &str) -> Result<PinnedAuthority, PickError> {
    let bad = |why: &str| PickError::BadAuthority(format!("authority '{spec}': {why}"));
    let (url, key_hex) = spec
        .rsplit_once('@')
        .ok_or_else(|| bad("expected URL@ED25519-PUBLIC-KEY-HEX"))?;
    if !(url.starts_with("http://") || url.starts_with("https://")) || url.len() <= 8 {
        return Err(bad("the URL must start with http:// or https://"));
    }
    let raw = hex::decode(key_hex.trim()).map_err(|_| bad("the key is not hex"))?;
    let raw: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| bad("the key must be 32 bytes"))?;
    let key = VerifyingKey::from_bytes(&raw).map_err(|_| bad("not an Ed25519 key"))?;
    Ok(PinnedAuthority {
        url: url.trim_end_matches('/').to_string(),
        key,
    })
}

pub fn verified_directory(body: &[u8], authority: &PinnedAuthority) -> Option<SignedDirectory> {
    if body.len() > MAX_DIRECTORY_BYTES {
        return None;
    }
    let signed = SignedDirectory::from_json(body).ok()?;
    signed.verify(&authority.key).ok()?;
    Some(signed)
}

pub fn choose(directories: &[SignedDirectory], quorum: usize) -> Option<RendezvousPoint> {
    let usable = |d: &crypto_gotham::directory::RelayDescriptor| {
        d.rendezvous_capable
            && d.rendezvous.is_none()
            && d.kem_pubkey_bytes().is_ok()
            && d.addr
                .parse::<SocketAddr>()
                .is_ok_and(|sa| sa.port() != 0 && is_public_address(sa.ip()))
    };
    for signed in directories {
        for candidate in signed.doc.relays.iter().filter(|d| usable(d)) {
            let listed_by = directories
                .iter()
                .filter(|other| {
                    other.doc.relays.iter().any(|d| {
                        usable(d)
                            && d.kem_pubkey_hex
                                .eq_ignore_ascii_case(&candidate.kem_pubkey_hex)
                            && d.addr == candidate.addr
                    })
                })
                .count();
            if listed_by >= quorum {
                return Some(RendezvousPoint {
                    kem_pubkey_hex: candidate.kem_pubkey_hex.to_ascii_lowercase(),
                    addr: candidate.addr.clone(),
                });
            }
        }
    }
    None
}

async fn fetch_directory(client: &reqwest::Client, authority: &PinnedAuthority) -> Option<Vec<u8>> {
    let response = client
        .get(format!("{}/directory", authority.url))
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?;
    if response
        .content_length()
        .is_some_and(|len| len > MAX_DIRECTORY_BYTES as u64)
    {
        return None;
    }
    let body = response.bytes().await.ok()?;
    Some(body.to_vec())
}

pub async fn pick(
    authorities: &[PinnedAuthority],
    quorum: usize,
) -> Result<RendezvousPoint, PickError> {
    if quorum == 0 || quorum > authorities.len() {
        return Err(PickError::BadQuorum {
            quorum,
            authorities: authorities.len(),
        });
    }
    let client = reqwest::Client::builder()
        .timeout(FETCH_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| PickError::BadAuthority(format!("http client: {e}")))?;
    let bodies = futures::future::join_all(
        authorities
            .iter()
            .map(|authority| fetch_directory(&client, authority)),
    )
    .await;
    let verified: Vec<SignedDirectory> = authorities
        .iter()
        .zip(bodies)
        .filter_map(|(authority, body)| verified_directory(&body?, authority))
        .collect();
    if verified.is_empty() {
        return Err(PickError::NoneVerified);
    }
    choose(&verified, quorum).ok_or(PickError::NoRendezvousPoint {
        verified: verified.len(),
        quorum,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypto_gotham::directory::{DirectoryDoc, RelayDescriptor, RelayTier};
    use ed25519_dalek::SigningKey;

    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }

    fn pinned(n: u8, url: &str) -> PinnedAuthority {
        PinnedAuthority {
            url: url.to_string(),
            key: key(n).verifying_key(),
        }
    }

    fn relay(n: u8, addr: &str, capable: bool) -> RelayDescriptor {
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
            rendezvous_capable: capable,
        }
    }

    fn signed(by: u8, relays: Vec<RelayDescriptor>) -> SignedDirectory {
        let doc = DirectoryDoc::new(relays, Duration::from_secs(3600)).unwrap();
        SignedDirectory::sign(doc, &key(by)).unwrap()
    }

    fn json(d: &SignedDirectory) -> Vec<u8> {
        d.to_json_pretty().unwrap().into_bytes()
    }

    const A: &str = "144.24.205.188:9101";
    const B: &str = "84.235.232.196:9102";

    #[test]
    fn a_relay_two_signed_directories_list_as_a_rendezvous_point_is_chosen() {
        let one = signed(1, vec![relay(1, A, true), relay(2, B, true)]);
        let two = signed(2, vec![relay(2, B, true)]);
        let three = signed(3, vec![]);
        let chosen = choose(&[one, two, three], 2).expect("a point two authorities list");
        assert_eq!(chosen.addr, B);
        assert_eq!(chosen.kem_pubkey_hex, hex::encode([102u8; 32]));
    }

    #[test]
    fn a_relay_only_one_authority_lists_is_never_chosen_at_quorum_two() {
        let one = signed(1, vec![relay(1, A, true)]);
        let two = signed(2, vec![relay(2, B, true)]);
        assert_eq!(choose(&[one, two], 2), None);
    }

    #[test]
    fn two_authorities_must_agree_on_the_address_of_the_relay() {
        let one = signed(1, vec![relay(1, A, true)]);
        let mut moved = relay(1, A, true);
        moved.addr = B.to_string();
        let two = signed(2, vec![moved]);
        assert_eq!(choose(&[one, two], 2), None);
    }

    #[test]
    fn a_relay_is_a_rendezvous_point_only_where_every_authority_says_so() {
        let one = signed(1, vec![relay(1, A, true)]);
        let two = signed(2, vec![relay(1, A, false)]);
        assert_eq!(choose(&[one, two], 2), None);
    }

    #[test]
    fn addresses_nothing_can_reach_and_hosted_relays_are_not_rendezvous_points() {
        for addr in [
            "10.0.0.5:443",
            "192.168.1.9:443",
            "100.64.1.1:443",
            "192.0.2.1:443",
            "[fd00::1]:443",
            "0.0.0.0:443",
            "not-an-address",
            "144.24.205.188:0",
        ] {
            let one = signed(1, vec![relay(1, addr, true)]);
            let two = signed(2, vec![relay(1, addr, true)]);
            assert_eq!(choose(&[one, two], 2), None, "{addr}");
        }
        let mut hosted = relay(1, A, true);
        hosted.rendezvous = Some(hex::encode([9u8; 32]));
        let one = signed(1, vec![hosted.clone()]);
        let two = signed(2, vec![hosted]);
        assert_eq!(choose(&[one, two], 2), None);
        let mut short = relay(1, A, true);
        short.kem_pubkey_hex = "ab".into();
        let one = signed(1, vec![short.clone()]);
        let two = signed(2, vec![short]);
        assert_eq!(choose(&[one, two], 2), None);
    }

    #[test]
    fn an_ipv6_rendezvous_point_is_chosen_with_its_brackets() {
        let one = signed(1, vec![relay(1, "[2a01:e0a:1::1]:9101", true)]);
        let two = signed(2, vec![relay(1, "[2a01:e0a:1::1]:9101", true)]);
        assert_eq!(
            choose(&[one, two], 2).map(|p| p.addr),
            Some("[2a01:e0a:1::1]:9101".to_string())
        );
    }

    #[test]
    fn a_directory_is_read_only_if_the_pinned_key_signed_it() {
        let genuine = signed(1, vec![relay(1, A, true)]);
        assert!(verified_directory(&json(&genuine), &pinned(1, "http://a")).is_some());
        assert!(
            verified_directory(&json(&genuine), &pinned(2, "http://a")).is_none(),
            "signed by a key the installer does not pin"
        );
        let forged = signed(9, vec![relay(1, A, true)]);
        assert!(verified_directory(&json(&forged), &pinned(1, "http://a")).is_none());
        let mut edited = genuine.clone();
        edited.doc.relays.push(relay(7, B, true));
        assert!(verified_directory(&json(&edited), &pinned(1, "http://a")).is_none());
        assert!(verified_directory(b"not json", &pinned(1, "http://a")).is_none());
        assert!(
            verified_directory(&vec![b' '; MAX_DIRECTORY_BYTES + 1], &pinned(1, "http://a"))
                .is_none()
        );
    }

    #[test]
    fn an_expired_directory_is_not_read() {
        let mut doc =
            DirectoryDoc::new(vec![relay(1, A, true)], Duration::from_secs(3600)).unwrap();
        doc.valid_after -= 7200;
        doc.valid_until -= 7200;
        let old = SignedDirectory::sign(doc, &key(1)).unwrap();
        assert!(verified_directory(&json(&old), &pinned(1, "http://a")).is_none());
    }

    #[test]
    fn a_pinned_authority_is_a_url_and_a_key() {
        let hex_key = hex::encode(key(1).verifying_key().to_bytes());
        let parsed = parse_pinned(&format!("http://144.24.205.188:8443/@{hex_key}")).unwrap();
        assert_eq!(parsed.url, "http://144.24.205.188:8443");
        for bad in [
            "http://144.24.205.188:8443",
            &format!("144.24.205.188:8443@{hex_key}"),
            &format!("ftp://x@{hex_key}"),
            "http://x@zz",
            &format!("http://x@{}", &hex_key[2..]),
            "@",
            "",
        ] {
            assert!(parse_pinned(bad).is_err(), "{bad}");
        }
    }

    async fn serve(body: Vec<u8>) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(&body).await;
            }
        });
        url
    }

    #[tokio::test]
    async fn the_point_comes_from_what_two_pinned_authorities_signed_and_not_from_a_third_party() {
        let shared = relay(2, B, true);
        let first = serve(json(&signed(1, vec![relay(1, A, true), shared.clone()]))).await;
        let second = serve(json(&signed(2, vec![shared.clone()]))).await;
        let impostor = serve(json(&signed(
            9,
            vec![relay(66, "198.51.100.66:443", true), relay(1, A, true)],
        )))
        .await;
        let authorities = vec![pinned(1, &first), pinned(2, &second), pinned(3, &impostor)];
        let point = pick(&authorities, 2).await.unwrap();
        assert_eq!(point.addr, B);

        let only_the_impostor = vec![pinned(3, &impostor), pinned(4, &impostor)];
        assert_eq!(
            pick(&only_the_impostor, 2).await,
            Err(PickError::NoneVerified)
        );

        let lone = serve(json(&signed(1, vec![relay(1, A, true)]))).await;
        let other = serve(json(&signed(2, vec![relay(2, B, true)]))).await;
        assert_eq!(
            pick(&[pinned(1, &lone), pinned(2, &other)], 2).await,
            Err(PickError::NoRendezvousPoint {
                verified: 2,
                quorum: 2
            })
        );
        assert_eq!(
            pick(&[pinned(1, &lone)], 2).await,
            Err(PickError::BadQuorum {
                quorum: 2,
                authorities: 1
            })
        );
        assert_eq!(
            pick(&[], 1).await,
            Err(PickError::BadQuorum {
                quorum: 1,
                authorities: 0
            })
        );
    }

    #[tokio::test]
    async fn an_authority_that_does_not_answer_is_one_authority_fewer() {
        let dead = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            format!("http://{}", l.local_addr().unwrap())
        };
        let first = serve(json(&signed(1, vec![relay(2, B, true)]))).await;
        let second = serve(json(&signed(2, vec![relay(2, B, true)]))).await;
        let point = pick(
            &[pinned(1, &first), pinned(2, &second), pinned(3, &dead)],
            2,
        )
        .await
        .unwrap();
        assert_eq!(point.addr, B);
    }
}
