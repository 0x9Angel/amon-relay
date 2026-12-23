// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
// Copyright (C) 2026 0x9Angel.

use std::io::{BufReader, BufWriter};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use crypto_gotham::mailbox::{
    Mailbox, MailboxLimits, MailboxPolicy, MailboxSnapshot, Tallies, DEFAULT_STORE_BYTES,
    SNAPSHOT_SLICE_BYTES,
};
use rand::{rngs::OsRng, RngCore};
use tokio::sync::Mutex;
use tracing::{info, warn};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use crypto_gotham::directory::{DirectoryDoc, RelayDescriptor, RelayTier, SignedDirectory};
use crypto_gotham_relay::limits::{
    DEFAULT_MAX_CONNECTIONS, DEFAULT_MAX_CONNECTIONS_PER_SITE, DEFAULT_MAX_CONNECTIONS_PER_SOURCE,
};
use crypto_gotham_relay::pool::next_hops::{spawn_persistence, spawn_refusal_report, NextHops};
use crypto_gotham_relay::Relay;
use ed25519_dalek::SigningKey;
use serde::Deserialize;

const UPNP_LEASE_SECS: u32 = 3600;
const NEXT_HOPS_PERSIST_EVERY: Duration = Duration::from_secs(60);
const REFUSAL_REPORT_EVERY: Duration = Duration::from_secs(60);

fn serve_limits(
    max_connections: u32,
    max_per_source: u32,
    max_per_site: u32,
) -> crypto_gotham_relay::limits::ServeLimits {
    crypto_gotham_relay::limits::ServeLimits {
        max_connections: max_connections as usize,
        max_per_source: max_per_source as usize,
        max_per_site: max_per_site as usize,
        ..crypto_gotham_relay::limits::ServeLimits::default()
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(e) => {
                warn!(error = %e, "cannot install SIGTERM handler; Ctrl-C only");
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[derive(Parser, Debug)]
#[command(name = "gotham-relay", version, about = "Amon network relay")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,

    #[arg(
        help = "Verbosity (set `RUST_LOG=info|debug|trace`)",
        long,
        env = "RUST_LOG",
        default_value = "info",
        global = true
    )]
    log: String,
}

#[derive(Subcommand, Debug)]
#[allow(clippy::large_enum_variant)]
enum Cmd {
    #[command(about = "Generate a fresh X25519 identity keypair and write it to `--key-file`")]
    Keygen {
        #[arg(help = "Destination path. Aborts if file already exists", long)]
        key_file: PathBuf,
    },
    #[command(about = "Print the public key associated with `--key-file` (hex)")]
    Pubkey {
        #[arg(long)]
        key_file: PathBuf,
    },
    #[command(
        about = "Say whether this relay is actually carrying traffic, in plain language",
        long_about = "Say whether this relay is actually carrying traffic, in plain language.\n\nA volunteer who runs the installer gets a binary that starts, a service that reports \"active\", and no way whatsoever to tell that the network is ignoring them. Enrolling with one authority is not enough (clients need a quorum), an unlabelled relay is never selected, and a relay whose UDP port is filtered by the provider looks healthy from the inside. All of those produce a relay that runs and carries nothing."
    )]
    Doctor {
        #[arg(help = "Path to the X25519 identity secret key", long)]
        key_file: PathBuf,

        #[arg(
            help = "Directory authorities to ask. Repeat the flag; defaults to the three that ship with the app",
            long
        )]
        authority_url: Vec<String>,

        #[arg(
            help = "How many authorities must list us for clients to accept the relay",
            long,
            default_value_t = 2
        )]
        quorum: usize,
    },
    #[command(
        about = "Print a rendezvous point that pinned authorities signed, for the installers",
        long_about = "Print a rendezvous point that pinned authorities signed, for the installers.\n\nReads the directory of every `--authority`, keeps only those signed by the Ed25519 key given with the URL, and prints `KEM-PUBLIC-KEY-HEX ADDRESS` of the first rendezvous-capable relay that at least `--quorum` of them list at the same public address. Exits 1, printing nothing, when no authority's directory verifies or no relay qualifies: an installer that cannot verify its rendezvous point does not pick one."
    )]
    RendezvousPoint {
        #[arg(
            help = "A pinned authority as URL@ED25519-PUBLIC-KEY-HEX. Repeat the flag",
            long,
            required = true
        )]
        authority: Vec<String>,

        #[arg(
            help = "How many of the authorities must list the same relay at the same address",
            long,
            default_value_t = 2
        )]
        quorum: usize,
    },
    #[command(about = "Run the relay daemon")]
    Run {
        #[arg(help = "Path to the X25519 identity secret key", long)]
        key_file: PathBuf,

        #[arg(
            help = "UDP/QUIC listen port (will become the QUIC port in P2.next)",
            long,
            default_value_t = 443
        )]
        listen_port: u16,

        #[arg(
            help = "Interface to bind, as a numeric IP. Default `::` = all interfaces (dual-stack, reachable from other machines). Pin to a specific LAN/public IP to restrict the NIC. Hostnames are NOT resolved — the routing layer addresses relays by IP. The address you ADVERTISE in the signed directory must be reachable by peers (a public IP or port-forwarded NAT mapping), which may differ from the bind interface",
            long,
            default_value = "::"
        )]
        listen_host: String,

        #[arg(
            help = "Mean Poisson delay in microseconds",
            long_help = "Mean Poisson delay in microseconds.\n\nAn earlier default of 20 ms sat below the jitter of an ordinary internet path: an observer watching a relay's two links could pair packets by arrival order with no statistics at all, so the hold cost latency and bought no mixing. This is the fallback applied to any packet carrying `delay_micros == 0` (cover traffic, older senders), so it has to be a value that actually mixes. 500 ms is the Balanced mean.",
            long,
            default_value_t = 500_000
        )]
        delay_micros: u64,

        #[arg(
            help = "Max entries in the replay cache",
            long,
            default_value_t = 1_000_000
        )]
        replay_size: usize,

        #[arg(
            help = "TTL of replay cache entries, seconds",
            long,
            default_value_t = 86_400
        )]
        replay_ttl_secs: u64,

        #[arg(
            help = "Keep the replay cache across restarts, at this path",
            long_help = "Keep the replay cache across restarts, at this path.\n\nWithout it the cache lives only in RAM: a restart forgets every packet this relay has seen, and one captured beforehand and replayed after is accepted as fresh. That is a confirmation attack for the price of waiting for an upgrade window. The file holds γ MACs and timestamps only — no addresses, no payloads — but read the Privacy posture section of crypto-gotham-relay/README.md before enabling it on a machine that might be seized: it does record that SOME packet passed, and when.",
            long
        )]
        replay_cache_path: Option<PathBuf>,

        #[arg(
            help = "Refuse headers built with the v2 MAC construction",
            long_help = "Refuse headers built with the v2 MAC construction.\n\nv2 authenticates ONE slot of the routing block, which is the tagging channel: an entry relay marks the exit's slot, a colluding exit reads it back, and the packet still routes. Off by default so clients that have not updated keep working; turn it on once every client this relay serves emits VERSION 3 — with it on, every packet from an un-updated client is dropped.\n\nThe relay logs loudly while it is off and v2 traffic arrives. The first build shipped that log message naming this flag before the flag existed; an operator who followed it took their relay down on `unexpected argument`. It exists now.",
            long,
            default_value_t = false
        )]
        strict_header_v3: bool,

        #[arg(
            help = "Max inbound packets/sec before shedding (token bucket, burst = 2×). Protects CPU and connection from a flood. `0` = unlimited. Default 2000 pps (~4 MB/s) is far above any realistic per-relay load yet caps egregious abuse",
            long,
            default_value_t = 2000.0
        )]
        max_pps: f64,

        #[arg(
            help = "Rolling 24 h wire-byte budget before shedding. The real guard for metered/capped links (mobile, Freebox data plans). `0` = unlimited (default). Example: `--max-bytes-per-day 5000000000` caps the relay at ~5 GB/day",
            long,
            default_value_t = 0
        )]
        max_bytes_per_day: u64,

        #[arg(
            help = "Most connections served at once, all sources together",
            long,
            default_value_t = DEFAULT_MAX_CONNECTIONS as u32,
            value_parser = clap::value_parser!(u32).range(1..)
        )]
        max_connections: u32,

        #[arg(
            help = "Most connections served at once from one IPv4 address or one IPv6 /64",
            long_help = "Most connections served at once from one IPv4 address or one IPv6 /64.\n\nAn app opens a fresh connection for every mailbox read and every deposit, so an office or carrier-grade NAT that puts hundreds of users behind one address can reach the default. Connections over the cap are closed at once and counted; the relay warns once a minute, without naming anyone, how many it turned away. Raise this when that warning shows genuine traffic.",
            long,
            default_value_t = DEFAULT_MAX_CONNECTIONS_PER_SOURCE as u32,
            value_parser = clap::value_parser!(u32).range(1..)
        )]
        max_connections_per_source: u32,

        #[arg(
            help = "Most connections served at once from one IPv6 /48 site",
            long,
            default_value_t = DEFAULT_MAX_CONNECTIONS_PER_SITE as u32,
            value_parser = clap::value_parser!(u32).range(1..)
        )]
        max_connections_per_site: u32,

        #[arg(
            help = "Directory authority base URL (e.g. `https://dir.example.org`). When set, the relay auto-enrolls and heartbeats so the network forms itself — no manual directory editing. Requires `--advertise-addr`",
            long
        )]
        authority_url: Option<String>,

        #[arg(
            help = "k-of-n admission: ADDITIONAL directory authority base URLs to also enroll with (repeat the flag). The relay sends every authority the same enrollment so their independent attestations combine into one quorum certificate — a consuming app admits this relay only once `k` distinct authorities have vouched for it. Each authority's PoP key is auto-fetched from its own `/pop`. No effect without `--authority-url`",
            long
        )]
        extra_authority_url: Vec<String>,

        #[arg(
            help = "Public `ip:port` peers should reach this relay on (e.g. `203.0.113.7:443`). May differ from `--listen-host` under NAT/port-forward. When `--authority-url` is set and this is omitted, the relay tries UPnP-IGD auto-configuration (see `--no-upnp`)",
            long
        )]
        advertise_addr: Option<String>,

        #[arg(
            help = "Disable automatic UPnP-IGD NAT port-mapping. By default, when `--authority-url` is set but `--advertise-addr` is omitted, the relay asks the local router (UPnP) to open its UDP port and auto-detects the public address — so a volunteer behind a home NAT needs no manual port-forward. Pass this on hosts with a public IP or a manual mapping",
            long,
            default_value_t = false
        )]
        no_upnp: bool,

        #[arg(
            help = "RFC B3: run as a CGNAT relay reachable ONLY via a rendezvous relay R. Value is R's X25519 key (64-hex). Requires `--rendezvous-addr`. The relay dials R, keeps a persistent reverse tunnel, and enrolls with no dialable address (the authority proves liveness by asking R). Use this when you have no public IP / cannot port-forward (mobile, Freebox with broken UPnP, double-NAT). Mutually exclusive with `--rendezvous-capable`",
            long
        )]
        rendezvous_key: Option<String>,

        #[arg(
            help = "RFC B3: `ip:port` of the rendezvous relay R to dial (with `--rendezvous-key`)",
            long
        )]
        rendezvous_addr: Option<String>,

        #[arg(
            help = "RFC B3: advertise that this directly-reachable relay is willing to serve as a rendezvous point for CGNAT relays",
            long,
            default_value_t = false
        )]
        rendezvous_capable: bool,

        #[arg(
            help = "RFC B3 §4: the directory authority's X25519 PoP public key (64-hex), used to compute the DH-MAC possession proof for a CGNAT (rendezvous) enrollment. The authority prints this at startup. Required with `--rendezvous-key`",
            long
        )]
        authority_pop_key: Option<String>,

        #[arg(
            help = "Enrollment token given by the authority operator. Also read from `GOTHAM_ENROLL_TOKEN`. It never leaves this relay: each enrollment carries a MAC keyed with it",
            long,
            env = "GOTHAM_ENROLL_TOKEN"
        )]
        enroll_token: Option<String>,

        #[arg(
            help = "Read the enrollment token from this file (first line, trimmed); it takes precedence over `--enroll-token` and `GOTHAM_ENROLL_TOKEN`. On Unix the file must not be readable by every local user",
            long
        )]
        enroll_token_file: Option<PathBuf>,

        #[arg(
            help = "Tier to advertise: `entry|mix|exit`. Default `mix` (a middle hop sees neither the client nor the recipient — safest for volunteers)",
            long,
            default_value = "mix"
        )]
        tier: String,

        #[arg(help = "Optional ISO 3166-1 country code to publish (e.g. `FR`)", long)]
        country: Option<String>,

        #[arg(
            help = "Operator nickname to publish. Clients never put two relays of one operator on a path, and an unlabelled relay is never routed. With a per-operator enrollment token, it must be the operator the token was issued to",
            long
        )]
        operator: Option<String>,

        #[arg(
            help = "Seconds between enrollment heartbeats",
            long,
            default_value_t = 300
        )]
        heartbeat_secs: u64,

        #[arg(
            help = "Host a store-and-forward mailbox so messages to offline peers survive until they reconnect (the always-on relays run with this). Clients discover mailbox hosts via the directory `mailbox` flag",
            long,
            default_value_t = false
        )]
        mailbox: bool,

        #[arg(
            help = "Persist the mailbox store to this path (MessagePack snapshot) so it survives a relay restart. Only used with `--mailbox`; if unset the mailbox is memory-only (messages are lost on restart)",
            long
        )]
        mailbox_store: Option<PathBuf>,

        #[arg(
            help = "Most bytes of sealed mail the mailbox keeps (default: an eighth of the machine's memory, between 32 MiB and 512 MiB)",
            long_help = "Most bytes of sealed mail the mailbox keeps.\n\nThe whole store lives in memory, and so does the slice of it being written to the snapshot every five minutes. Left unset, the relay takes an eighth of the machine's memory where it can read it (Linux), never less than 32 MiB nor more than 512 MiB, and every other ceiling of the mailbox follows from it: messages, mailboxes, and each sender's share. Raise it on a host with memory to spare, or lower it on a small one. A snapshot written under a larger ceiling is cut to this one, soonest-to-expire mail first, when the relay restarts.",
            long,
            value_parser = clap::value_parser!(u64).range(1048576..)
        )]
        mailbox_max_bytes: Option<u64>,

        #[arg(
            help = "Most sealed messages the mailbox keeps (default: follows --mailbox-max-bytes, at most 1000000)",
            long,
            value_parser = clap::value_parser!(u64).range(1..)
        )]
        mailbox_max_messages: Option<u64>,

        #[arg(
            help = "Most mailboxes the mailbox keeps (default: follows --mailbox-max-bytes, at most 100000)",
            long,
            value_parser = clap::value_parser!(u64).range(1..)
        )]
        mailbox_max_mailboxes: Option<u64>,

        #[arg(
            help = "TRANSITION ONLY — serve mailbox fetches that carry no possession proof",
            long_help = "TRANSITION ONLY — serve mailbox fetches that carry no possession proof.\n\nA fetch REMOVES the messages it returns, and a mailbox address is just `blake3(domain || recipient_pubkey)` over a PUBLIC key. With this flag set, anyone ever handed a user's network public key — every contact, anyone holding an invitation URI — can silently delete that user's offline messages. Set it only while clients that predate the proof are still in the field, and drop it as soon as they update.",
            long,
            default_value_t = false
        )]
        allow_unauthenticated_mailbox_fetch: bool,

        #[arg(
            help = "Refuse mixnet mailbox fetches whose reply block carries no issue stamp",
            long_help = "Refuse mixnet mailbox fetches whose reply block carries no issue stamp.\n\nA fetch sent over the mixnet hands this host a single-use reply block (SURB): the host drains the mailbox and sends the mail back along it. A request whose reply block is stamped with the minute it was issued is served once, and only while the stamp lies between ten minutes behind and two minutes ahead of this host's clock; an unstamped one cannot be told apart from its replay. Apps up to 2.4.6 never stamp, and fetch over the mixnet as soon as the directory offers three-hop paths: with this flag set, those fetches go unanswered. Set it once every app you serve stamps its requests.",
            long,
            default_value_t = false
        )]
        refuse_unstamped_surb_fetch: bool,

        #[arg(
            help = "LOCAL TEST NETWORKS ONLY: forward to loopback, private and other non-public addresses",
            long,
            default_value_t = false
        )]
        allow_private_next_hops: bool,

        #[arg(
            help = "Enable peer-to-peer directory gossip (serves `gotham-dir/1` and runs anti-entropy). Requires `--advert-key`, `--admission-cert`, `--authority-set`, and `--advertise-addr`",
            long,
            default_value_t = false
        )]
        gossip: bool,

        #[arg(
            help = "Ed25519 advertisement signing key (the relay's gossip identity), 64-hex or 32-byte raw. Distinct from the X25519 `--key-file`",
            long
        )]
        advert_key: Option<PathBuf>,

        #[arg(
            help = "JSON `AdmissionCert` issued by the k-of-n authorities for this relay",
            long
        )]
        admission_cert: Option<PathBuf>,

        #[arg(
            help = "JSON `AuthoritySet` to pin (the k-of-n directory authorities)",
            long
        )]
        authority_set: Option<PathBuf>,

        #[arg(
            help = "Bootstrap gossip peer as `ip:port@<x25519-kem-pubkey-hex>` (repeatable). Lets a fresh node join before its roster is populated",
            long = "gossip-seed"
        )]
        gossip_seeds: Vec<String>,

        #[arg(
            help = "Capabilities to advertise over gossip: `entry|mix|exit|all`. Defaults to `all`",
            long,
            default_value = "all"
        )]
        gossip_caps: String,

        #[arg(help = "Seconds between gossip rounds", long, default_value_t = 60)]
        gossip_interval_secs: u64,
    },
    #[command(
        about = "Sign a directory document (Ed25519) from a JSON list of relays. Used by `infra/scripts/sign-directory.sh` to produce a `gotham-bootstrap.json` that each Amon Messenger app trusts"
    )]
    SignDirectory {
        #[arg(
            help = "Ed25519 signing key (X25519 secret key reinterpreted as Ed25519 seed). Generate with `keygen`",
            long
        )]
        authority_key: PathBuf,
        #[arg(
            help = "Input JSON: a list of `{ node_id_hex, addr, capabilities }` objects (one per relay)",
            long
        )]
        relays: PathBuf,
        #[arg(help = "Output path for the signed directory JSON", long)]
        output: PathBuf,
        #[arg(
            help = "How long the directory is valid (seconds). Default: 30 days",
            long,
            default_value_t = 2_592_000
        )]
        valid_secs: u64,
    },
}

fn parse_listen_addr(host: &str, port: u16) -> std::io::Result<SocketAddr> {
    let ip: IpAddr = host.trim().parse().map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("--listen-host must be a numeric IP (v4/v6), got `{host}`"),
        )
    })?;
    Ok(SocketAddr::new(ip, port))
}

fn init_logging(filter: &str) {
    use tracing_subscriber::EnvFilter;
    let _ = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new(filter))
        .with_target(false)
        .try_init();
}

fn read_key_file(path: &PathBuf) -> std::io::Result<[u8; 32]> {
    let raw = std::fs::read_to_string(path)?;
    let trimmed = raw.trim();
    let bytes = hex::decode(trimmed).map_err(|e| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, format!("bad hex: {e}"))
    })?;
    if bytes.len() != 32 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "secret key file must be 64 hex chars (32 bytes)",
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn read_enroll_token_file(path: &PathBuf) -> std::io::Result<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)?.permissions().mode() & 0o777;
        if mode & 0o007 != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "{} is mode {mode:o}: the enrollment token must not be readable by \
                     every local user; run `chmod o-rwx` on it",
                    path.display()
                ),
            ));
        }
    }
    let raw = zeroize::Zeroizing::new(std::fs::read_to_string(path)?);
    let token = raw.lines().next().unwrap_or_default().trim().to_string();
    if token.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} holds no enrollment token", path.display()),
        ));
    }
    Ok(token)
}

fn write_key_file(path: &PathBuf, sk: &[u8; 32]) -> std::io::Result<()> {
    if path.exists() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "key file already exists — refusing to overwrite",
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    use std::io::Write;
    let hex = hex::encode(sk);
    f.write_all(hex.as_bytes())?;
    f.write_all(b"\n")?;
    Ok(())
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

const MIN_AUTO_MAILBOX_BYTES: usize = 32 * 1024 * 1024;

const MEMORY_SHARE_OF_THE_MAILBOX: u64 = 8;

fn default_mailbox_bytes(ram: Option<u64>) -> usize {
    ram.map_or(DEFAULT_STORE_BYTES, |ram| {
        usize::try_from(ram / MEMORY_SHARE_OF_THE_MAILBOX)
            .unwrap_or(DEFAULT_STORE_BYTES)
            .clamp(MIN_AUTO_MAILBOX_BYTES, DEFAULT_STORE_BYTES)
    })
}

fn parse_meminfo_total(meminfo: &str) -> Option<u64> {
    let kib: u64 = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))?
        .trim()
        .strip_suffix("kB")?
        .trim()
        .parse()
        .ok()?;
    kib.checked_mul(1024)
}

fn total_ram_bytes() -> Option<u64> {
    parse_meminfo_total(&std::fs::read_to_string("/proc/meminfo").ok()?)
}

fn mailbox_policy(
    max_bytes: Option<u64>,
    max_messages: Option<u64>,
    max_mailboxes: Option<u64>,
    ram: Option<u64>,
) -> MailboxPolicy {
    let as_usize = |n: u64| usize::try_from(n).unwrap_or(usize::MAX);
    let bytes = max_bytes.map_or_else(|| default_mailbox_bytes(ram), as_usize);
    let base = MailboxLimits::for_bytes(bytes);
    MailboxPolicy {
        keep_waiting_mail: true,
        ..MailboxPolicy::sized(MailboxLimits {
            bytes,
            messages: max_messages.map_or(base.messages, as_usize),
            mailboxes: max_mailboxes.map_or(base.mailboxes, as_usize),
        })
    }
}

fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".");
    name.push(suffix);
    PathBuf::from(name)
}

fn set_aside_as(path: &Path, why: &str) -> PathBuf {
    beside(path, why)
}

fn temporary_snapshot(path: &Path) -> PathBuf {
    beside(path, "tmp")
}

fn set_aside(path: &Path, why: &str) {
    let aside = set_aside_as(path, why);
    match std::fs::rename(path, &aside) {
        Ok(()) => {
            warn!(kept_as = %aside.display(), "the unreadable mailbox snapshot was kept aside")
        }
        Err(e) => warn!(error = %e, "could not keep the unreadable mailbox snapshot aside"),
    }
}

fn load_mailbox(path: Option<&PathBuf>, policy: MailboxPolicy) -> Mailbox {
    let start_empty = |policy: MailboxPolicy| {
        Mailbox::from_snapshot(policy, MailboxSnapshot::default(), now_unix())
    };
    let Some(path) = path else {
        return start_empty(policy);
    };
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return start_empty(policy),
        Err(e) => {
            warn!(error = %e, "mailbox snapshot cannot be opened — starting empty");
            set_aside(path, "unreadable");
            return start_empty(policy);
        }
    };
    match rmp_serde::from_read::<_, MailboxSnapshot>(BufReader::new(file)) {
        Ok(snap) => {
            let mut m = Mailbox::from_snapshot(policy, snap, now_unix());
            let cut = m.take_tallies().cut_on_restore;
            info!(
                pending = m.total(),
                cut_to_the_ceilings = cut,
                "loaded mailbox snapshot from disk"
            );
            if cut > 0 {
                warn!(
                    cut,
                    "the snapshot held more than this relay's mailbox ceilings allow; the mail \
                     soonest to expire was dropped (see --mailbox-max-bytes)"
                );
            }
            m
        }
        Err(e) => {
            warn!(error = %e, "mailbox snapshot corrupt — starting empty");
            set_aside(path, "corrupt");
            start_empty(policy)
        }
    }
}

fn persist_mailbox(path: &Path, handle: &Mutex<Mailbox>) -> std::io::Result<()> {
    static ONE_SNAPSHOT_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _turn = ONE_SNAPSHOT_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (ids, served) = {
        let mb = handle.blocking_lock();
        (mb.box_ids(), mb.surb_served_through())
    };
    let tmp = temporary_snapshot(path);
    let written = (|| {
        let mut out = BufWriter::new(std::fs::File::create(&tmp)?);
        crypto_gotham::mailbox::write_snapshot(&mut out, &ids, served, |ids| {
            handle
                .blocking_lock()
                .snapshot_slice(ids, SNAPSHOT_SLICE_BYTES)
        })
        .map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("serialize mailbox snapshot: {e}"),
            )
        })?;
        out.into_inner().map_err(|e| e.into_error())?.sync_all()
    })();
    match written {
        Ok(()) => std::fs::rename(&tmp, path),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

async fn persist_in_background(handle: Arc<Mutex<Mailbox>>, path: PathBuf, when: &'static str) {
    match tokio::task::spawn_blocking(move || persist_mailbox(&path, &handle)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => warn!(error = %e, when, "mailbox: snapshot failed"),
        Err(e) => warn!(error = %e, when, "mailbox: snapshot task did not finish"),
    }
}

const MAILBOX_MAINTENANCE_SECS: u64 = 300;

fn report_tallies(tallies: Tallies) {
    if tallies == Tallies::default() {
        return;
    }
    warn!(
        window_secs = MAILBOX_MAINTENANCE_SECS,
        rolled = tallies.rolled,
        refused_share = tallies.refused_share,
        refused_mailbox = tallies.refused_mailbox,
        refused_store = tallies.refused_store,
        "mailbox: deposits were refused for a sender's or a hop's share, a recipient's room or a \
         full store; mail already waiting is kept"
    );
}

fn spawn_mailbox_maintenance(handle: Arc<Mutex<Mailbox>>, store_path: Option<PathBuf>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(MAILBOX_MAINTENANCE_SECS));
        loop {
            tick.tick().await;
            let tallies = {
                let mut mb = handle.lock().await;
                let removed = mb.prune_expired(now_unix());
                if removed > 0 {
                    info!(removed, "mailbox: pruned expired entries");
                }
                mb.take_tallies()
            };
            report_tallies(tallies);
            if let Some(path) = store_path.clone() {
                persist_in_background(Arc::clone(&handle), path, "periodic").await;
            }
        }
    });
}

fn io_err(msg: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, msg.into())
}

#[allow(clippy::too_many_arguments)]
fn build_gossip(
    enabled: bool,
    x25519_sk: [u8; 32],
    kem_pubkey_hex: String,
    advertise_addr: Option<String>,
    advert_key: Option<PathBuf>,
    admission_cert: Option<PathBuf>,
    authority_set: Option<PathBuf>,
    gossip_seeds: Vec<String>,
    gossip_caps: &str,
    interval_secs: u64,
    next_hops: Arc<NextHops>,
) -> std::io::Result<Option<crypto_gotham_relay::GossipService>> {
    if !enabled {
        return Ok(None);
    }
    use crypto_gotham_directory::{AdmissionCert, AuthoritySet, Capabilities, Roster};

    let advertise =
        advertise_addr.ok_or_else(|| io_err("--advertise-addr is required with --gossip"))?;
    let advert_key = advert_key.ok_or_else(|| io_err("--advert-key is required with --gossip"))?;
    let cert_path =
        admission_cert.ok_or_else(|| io_err("--admission-cert is required with --gossip"))?;
    let set_path =
        authority_set.ok_or_else(|| io_err("--authority-set is required with --gossip"))?;

    let identity = SigningKey::from_bytes(&read_ed25519_seed(&advert_key)?);
    let set: AuthoritySet = serde_json::from_slice(&std::fs::read(&set_path)?)
        .map_err(|e| io_err(format!("authority-set JSON: {e}")))?;
    let admission: AdmissionCert = serde_json::from_slice(&std::fs::read(&cert_path)?)
        .map_err(|e| io_err(format!("admission-cert JSON: {e}")))?;

    let capabilities = match gossip_caps {
        "entry" => Capabilities::Entry,
        "mix" => Capabilities::Mix,
        "exit" => Capabilities::Exit,
        "all" => Capabilities::All,
        other => {
            return Err(io_err(format!(
                "unknown --gossip-caps `{other}` (entry|mix|exit|all)"
            )))
        }
    };

    let mut bootstrap = Vec::new();
    for s in &gossip_seeds {
        let (addr_s, kem_s) = s
            .split_once('@')
            .ok_or_else(|| io_err(format!("--gossip-seed `{s}` must be ip:port@<kem-hex>")))?;
        let addr: SocketAddr = addr_s
            .parse()
            .map_err(|_| io_err(format!("bad --gossip-seed addr `{addr_s}`")))?;
        let kem: [u8; 32] = hex::decode(kem_s)
            .map_err(|_| io_err("--gossip-seed kem is not hex"))?
            .as_slice()
            .try_into()
            .map_err(|_| io_err("--gossip-seed kem must be 32 bytes"))?;
        bootstrap.push((addr, kem));
    }

    let cfg = crypto_gotham_relay::GossipConfig {
        identity,
        kem_pubkey_hex,
        advertise_addr: advertise,
        capabilities,
        admission,
        noise_sk: x25519_sk,
        bootstrap,
    };
    let set = Arc::new(set);
    let roster = Arc::new(Mutex::new(Roster::new()));
    let node = crypto_gotham_relay::GossipNode::new(cfg, Arc::clone(&roster), Arc::clone(&set))
        .map_err(|e| io_err(format!("gossip node: {e}")))?
        .with_next_hops(next_hops);
    let service = node.service();
    crypto_gotham_relay::spawn_gossip_loop(
        Arc::new(node),
        Duration::from_secs(interval_secs.max(5)),
    );
    info!(caps = %gossip_caps, "directory gossip enabled");
    Ok(Some(service))
}

async fn watch_own_listing(pk_hex: String, authority_urls: Vec<String>) {
    const PERIOD: Duration = Duration::from_secs(300);
    const QUORUM: usize = 2;

    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            warn!(error = %e, "self-check disabled: could not build an HTTP client");
            return;
        }
    };

    let mut was_listed: Option<bool> = None;
    loop {
        tokio::time::sleep(PERIOD).await;

        let mut seen = 0usize;
        let mut asked = 0usize;
        for url in &authority_urls {
            let Ok(resp) = client.get(format!("{url}/directory")).send().await else {
                continue;
            };
            asked += 1;
            let Ok(body) = resp.text().await else {
                continue;
            };
            if body.contains(&pk_hex) {
                seen += 1;
            }
        }

        if asked == 0 {
            continue;
        }

        let listed = seen >= QUORUM;
        if was_listed == Some(listed) {
            continue;
        }
        was_listed = Some(listed);

        if listed {
            info!(
                authorities = seen,
                "self-check: this relay is listed and can carry traffic"
            );
        } else {
            warn!(
                listed_by = seen,
                quorum = QUORUM,
                "SELF-CHECK FAILED: clients are NOT using this relay. It is running, \
                 but fewer than the required number of authorities list it, so no \
                 message will be routed through it. Run `gotham-relay doctor \
                 --key-file <your key>` for the likely cause."
            );
        }
    }
}

const DEFAULT_AUTHORITIES: [&str; 3] = [
    "http://144.24.205.188:8443",
    "http://84.235.232.196:8443",
    "http://84.235.228.107:8443",
];

struct AuthorityView {
    url: String,
    reachable: bool,
    listed: bool,
    tier: Option<String>,
    operator: Option<String>,
    addr: Option<String>,
    rendezvous_capable: bool,
}

async fn ask_authority(url: &str, pk_hex: &str) -> AuthorityView {
    let mut view = AuthorityView {
        url: url.to_string(),
        reachable: false,
        listed: false,
        tier: None,
        operator: None,
        addr: None,
        rendezvous_capable: false,
    };
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
    {
        Ok(c) => c,
        Err(_) => return view,
    };
    let body = match client.get(format!("{url}/directory")).send().await {
        Ok(r) => match r.text().await {
            Ok(t) => t,
            Err(_) => return view,
        },
        Err(_) => return view,
    };
    view.reachable = true;
    let Ok(doc) = serde_json::from_str::<serde_json::Value>(&body) else {
        return view;
    };
    let relays = doc
        .get("doc")
        .and_then(|d| d.get("relays"))
        .and_then(|r| r.as_array())
        .cloned()
        .unwrap_or_default();
    for r in relays {
        if r.get("id_pubkey_hex").and_then(|v| v.as_str()) == Some(pk_hex) {
            view.listed = true;
            view.tier = r.get("tier").and_then(|v| v.as_str()).map(String::from);
            view.operator = r.get("operator").and_then(|v| v.as_str()).map(String::from);
            view.addr = r.get("addr").and_then(|v| v.as_str()).map(String::from);
            view.rendezvous_capable = r
                .get("rendezvous_capable")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            break;
        }
    }
    view
}

async fn run_doctor(pk_hex: &str, authorities: &[String], quorum: usize) -> i32 {
    println!("Relais {pk_hex}");
    println!();

    let mut views = Vec::new();
    for url in authorities {
        views.push(ask_authority(url, pk_hex).await);
    }

    let unreachable: Vec<&AuthorityView> = views.iter().filter(|v| !v.reachable).collect();
    let listed: Vec<&AuthorityView> = views.iter().filter(|v| v.listed).collect();

    println!("Autorites interrogees :");
    for v in &views {
        let state = if !v.reachable {
            "INJOIGNABLE".to_string()
        } else if v.listed {
            "vous connait".to_string()
        } else {
            "ne vous connait PAS".to_string()
        };
        println!("  {:<32} {}", v.url, state);
    }
    println!();

    if !unreachable.is_empty() {
        println!(
            "  {} autorite(s) injoignable(s) : le diagnostic est partiel.",
            unreachable.len()
        );
        println!("  Verifiez votre connexion sortante avant de conclure.");
        println!();
    }

    let n = listed.len();
    if n < quorum {
        println!("VERDICT : ce relais N'EST PAS UTILISE.");
        println!();
        println!("  {n} autorite(s) vous listent, il en faut {quorum}. Les applications",);
        println!("  n'acceptent un relais que lorsqu'un quorum d'autorites l'a atteste,");
        println!("  donc en l'etat aucun message ne passera par vous.");
        println!();
        if n == 0 {
            println!("  Aucune autorite ne vous connait. Les causes, par frequence :");
            println!("    1. Votre port UDP n'est pas joignable depuis l'exterieur.");
            println!("       Sur un VPS, pensez au pare-feu du FOURNISSEUR (groupe de");
            println!("       securite / security list), pas seulement a celui de la machine.");
            println!("       Derriere une box : relancez l'installeur avec GOTHAM_RENDEZVOUS=on,");
            println!("       aucune redirection de port n'est alors necessaire.");
            println!("    2. Le service ne tourne pas : systemctl status 'gotham-relay-*'");
            println!("    3. Enrolement refuse : journalctl -u 'gotham-relay-*' | grep -i reject");
        } else {
            println!("  Certaines autorites vous voient et d'autres non : l'enrolement");
            println!("  n'a ete fait qu'aupres d'une partie d'entre elles. Relancez");
            println!("  l'installeur, il les contacte toutes.");
        }
        return 1;
    }

    let sample = listed[0];
    println!(
        "Vu par {n} autorite(s) sur {} (quorum {quorum}) :",
        views.len()
    );
    println!(
        "  adresse            : {}",
        sample.addr.as_deref().unwrap_or("?")
    );
    println!(
        "  role               : {}",
        sample.tier.as_deref().unwrap_or("?")
    );
    println!(
        "  point de rendez-vous : {}",
        if sample.rendezvous_capable {
            "oui"
        } else {
            "non"
        }
    );
    println!(
        "  operateur          : {}",
        sample.operator.as_deref().unwrap_or("AUCUN")
    );
    println!();

    if sample.operator.is_none() {
        println!("VERDICT : ce relais NE SERA JAMAIS CHOISI.");
        println!();
        println!("  Il est bien enrole, mais sans etiquette d'operateur. La selection");
        println!("  de chemin refuse deux sauts dont elle ne peut pas PROUVER qu'ils");
        println!("  appartiennent a des operateurs differents, donc un relais sans");
        println!("  etiquette n'entre dans aucun chemin.");
        println!();
        println!("  Relancez l'installeur, ou ajoutez --operator <votre-nom> au service.");
        return 1;
    }

    println!("VERDICT : ce relais fonctionne et peut acheminer du trafic.");
    println!();
    println!("  Merci : chaque relais independant agrandit la foule dans laquelle");
    println!("  chaque message se fond.");
    0
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let cli = Cli::parse();
    if !matches!(cli.cmd, Cmd::RendezvousPoint { .. }) {
        init_logging(&cli.log);
    }

    match cli.cmd {
        Cmd::Keygen { key_file } => {
            let mut sk = [0u8; 32];
            OsRng.fill_bytes(&mut sk);
            sk[0] &= 248;
            sk[31] &= 127;
            sk[31] |= 64;
            write_key_file(&key_file, &sk)?;
            let pk = PublicKey::from(&StaticSecret::from(sk)).to_bytes();
            sk.zeroize();
            println!("public key: {}", hex::encode(pk));
            info!("wrote secret key to {}", key_file.display());
            Ok(())
        }

        Cmd::Pubkey { key_file } => {
            let sk = read_key_file(&key_file)?;
            let pk = PublicKey::from(&StaticSecret::from(sk)).to_bytes();
            println!("{}", hex::encode(pk));
            Ok(())
        }

        Cmd::Doctor {
            key_file,
            authority_url,
            quorum,
        } => {
            let sk = read_key_file(&key_file)?;
            let pk = PublicKey::from(&StaticSecret::from(sk)).to_bytes();
            let pk_hex = hex::encode(pk);
            let authorities = if authority_url.is_empty() {
                DEFAULT_AUTHORITIES.iter().map(|s| s.to_string()).collect()
            } else {
                authority_url
            };
            let code = run_doctor(&pk_hex, &authorities, quorum).await;
            std::process::exit(code);
        }
        Cmd::RendezvousPoint { authority, quorum } => {
            let parsed: Result<Vec<_>, _> = authority
                .iter()
                .map(|spec| crypto_gotham_relay::rendezvous_point::parse_pinned(spec))
                .collect();
            let picked = match parsed {
                Ok(pinned) => crypto_gotham_relay::rendezvous_point::pick(&pinned, quorum).await,
                Err(e) => Err(e),
            };
            match picked {
                Ok(point) => {
                    println!("{} {}", point.kem_pubkey_hex, point.addr);
                    Ok(())
                }
                Err(e) => {
                    eprintln!("rendezvous-point: {e}");
                    std::process::exit(1);
                }
            }
        }
        Cmd::Run {
            key_file,
            listen_port,
            listen_host,
            delay_micros,
            replay_size,
            replay_ttl_secs,
            replay_cache_path,
            strict_header_v3,
            max_pps,
            max_bytes_per_day,
            max_connections,
            max_connections_per_source,
            max_connections_per_site,
            authority_url,
            extra_authority_url,
            advertise_addr,
            no_upnp,
            enroll_token,
            enroll_token_file,
            tier,
            country,
            operator,
            heartbeat_secs,
            mailbox,
            mailbox_store,
            mailbox_max_bytes,
            mailbox_max_messages,
            mailbox_max_mailboxes,
            allow_unauthenticated_mailbox_fetch,
            refuse_unstamped_surb_fetch,
            allow_private_next_hops,
            gossip,
            advert_key,
            admission_cert,
            authority_set,
            gossip_seeds,
            gossip_caps,
            gossip_interval_secs,
            rendezvous_key,
            rendezvous_addr,
            rendezvous_capable,
            authority_pop_key,
        } => {
            let sk = read_key_file(&key_file)?;
            let enroll_token = match enroll_token_file {
                Some(path) => {
                    if enroll_token.is_some() {
                        warn!(
                            "both --enroll-token-file and --enroll-token (or GOTHAM_ENROLL_TOKEN) \
                             are set: the file is used"
                        );
                    }
                    Some(read_enroll_token_file(&path)?)
                }
                None => enroll_token,
            };
            let advertise_for_gossip = advertise_addr.clone();
            let mut relay = Relay::new(
                sk,
                replay_size,
                Duration::from_secs(replay_ttl_secs),
                delay_micros,
            )
            .with_rate_limit(max_pps, max_bytes_per_day);
            if strict_header_v3 {
                relay = relay.strict_header_v3();
                info!("strict header v3: refusing v2 headers (the v2 tagging channel is closed)");
            }
            if let Some(path) = replay_cache_path.clone() {
                relay = relay.with_replay_persistence(path);
            } else {
                warn!(
                    "replay cache is memory-only: a restart forgets every packet seen and \
                     reopens the replay window. Set --replay-cache-path to keep it."
                );
            }
            let pk_hex = hex::encode(relay.identity_public_key());
            let relay = Arc::new(Mutex::new(relay));

            let authority_pop_pk = authority_pop_key
                .as_deref()
                .and_then(|h| hex::decode(h).ok())
                .and_then(|v| <[u8; 32]>::try_from(v).ok());
            let rendezvous_queriers =
                crypto_gotham_relay::transport::querier_keys(authority_pop_pk);

            let mut advertised: Option<SocketAddr> = None;
            if let Some(url) = authority_url {
                let advertise = if rendezvous_key.is_some() {
                    String::new()
                } else {
                    match advertise_addr {
                        Some(a) => {
                            let _: SocketAddr = a.parse().map_err(|_| {
                                std::io::Error::new(
                                    std::io::ErrorKind::InvalidInput,
                                    format!("--advertise-addr must be ip:port, got `{a}`"),
                                )
                            })?;
                            a
                        }
                        None if !no_upnp => {
                            info!(
                            "no --advertise-addr set — attempting UPnP-IGD NAT auto-configuration…"
                        );
                            let mapping = crypto_gotham_relay::nat::upnp_autoconfigure(
                                listen_port,
                                UPNP_LEASE_SECS,
                            )
                            .await
                            .map_err(|e| {
                                std::io::Error::other(format!(
                                    "{e}. Set --advertise-addr <ip:port> manually (public IP or a \
                                 port-forwarded mapping), or pass --no-upnp to skip this."
                                ))
                            })?;
                            mapping.external.to_string()
                        }
                        None => {
                            return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "--advertise-addr is required with --authority-url (UPnP disabled via --no-upnp)",
                        ));
                        }
                    }
                };
                advertised = advertise.parse().ok();
                let tier = crypto_gotham_relay::enroll_client::parse_tier(&tier)
                    .map_err(std::io::Error::other)?;
                let cfg = crypto_gotham_relay::enroll_client::EnrollConfig {
                    authority_url: url,
                    extra_authority_urls: extra_authority_url,
                    advertise_addr: advertise,
                    kem_pubkey_hex: pk_hex.clone(),
                    tier,
                    token: enroll_token,
                    country,
                    operator,
                    heartbeat: Duration::from_secs(heartbeat_secs.max(1)),
                    rendezvous: rendezvous_key.clone(),
                    rendezvous_capable,
                    mailbox,
                    relay_sk: sk,
                    authority_pop_pk,
                    pop_key_sink: rendezvous_capable.then(|| rendezvous_queriers.clone()),
                };
                info!("auto-enrollment enabled — announcing to directory authority");
                let watch_urls: Vec<String> = std::iter::once(cfg.authority_url.clone())
                    .chain(cfg.extra_authority_urls.iter().cloned())
                    .collect();
                let watch_pk = pk_hex.clone();
                tokio::spawn(crypto_gotham_relay::enroll_client::run_enrollment_loop(cfg));
                tokio::spawn(watch_own_listing(watch_pk, watch_urls));
            } else {
                warn!(
                    "no --authority-url set: this relay will forward packets but will \
                     NOT enroll in any directory, so clients cannot discover it. Pass \
                     --authority-url <url> --advertise-addr <ip:port> to join the network."
                );
            }
            info!(
                listen_port,
                delay_micros,
                replay_size,
                replay_ttl_secs,
                max_pps,
                max_bytes_per_day,
                "gotham-relay starting"
            );
            info!("identity public key: {pk_hex}");

            let mailbox_handle = if mailbox {
                let ram = total_ram_bytes();
                let policy = mailbox_policy(
                    mailbox_max_bytes,
                    mailbox_max_messages,
                    mailbox_max_mailboxes,
                    ram,
                );
                info!(
                    max_bytes = policy.max_total_bytes,
                    max_messages = policy.max_total_msgs,
                    max_mailboxes = policy.max_mailboxes,
                    max_bytes_per_source = policy.max_bytes_per_source,
                    machine_memory = ram,
                    "mailbox ceilings"
                );
                let store = load_mailbox(mailbox_store.as_ref(), policy);
                let handle = Arc::new(Mutex::new(store));
                spawn_mailbox_maintenance(Arc::clone(&handle), mailbox_store.clone());
                crypto_gotham_relay::set_allow_unauthenticated_mailbox_fetch(
                    allow_unauthenticated_mailbox_fetch,
                );
                if allow_unauthenticated_mailbox_fetch {
                    warn!(
                        "--allow-unauthenticated-mailbox-fetch is SET: any holder of a \
                         recipient's PUBLIC key can delete their offline messages. \
                         Drop this flag once clients have updated."
                    );
                }
                info!(
                    persist = mailbox_store.is_some(),
                    refuse_unstamped_surb_fetch, "mailbox hosting enabled"
                );
                Some(handle)
            } else {
                None
            };

            let next_hops = Arc::new(if allow_private_next_hops {
                warn!(
                    "--allow-private-next-hops is SET: whoever builds a packet can make this \
                     relay connect to loopback, private and link-local addresses, including this \
                     host and its cloud metadata service. For local test networks only."
                );
                NextHops::any_unicast()
            } else {
                NextHops::public_only()
            });
            for own in advertise_for_gossip.iter().filter_map(|a| a.parse().ok()) {
                next_hops.add_own(own);
            }
            if let Ok(listen) = parse_listen_addr(&listen_host, listen_port) {
                next_hops.add_own(listen);
            }
            if let Some(own) = advertised {
                next_hops.add_own(own);
            }
            spawn_refusal_report(&next_hops, REFUSAL_REPORT_EVERY);
            let next_hops_store = replay_cache_path.as_deref().map(|p| beside(p, "hops"));
            if let Some(path) = &next_hops_store {
                match next_hops.load(path) {
                    Ok(n) => info!(known = n, "known next hops restored"),
                    Err(e) => warn!(error = %e, "could not read the known next hops"),
                }
                spawn_persistence(&next_hops, path.clone(), NEXT_HOPS_PERSIST_EVERY);
            }

            let gossip_service = build_gossip(
                gossip,
                sk,
                pk_hex.clone(),
                advertise_for_gossip,
                advert_key,
                admission_cert,
                authority_set,
                gossip_seeds,
                &gossip_caps,
                gossip_interval_secs,
                Arc::clone(&next_hops),
            )?;

            let mailbox_delivery = mailbox_handle
                .as_ref()
                .map(|mb| {
                    crypto_gotham_relay::make_mailbox_service_handler_within(
                        sk,
                        Arc::clone(mb),
                        refuse_unstamped_surb_fetch,
                        Arc::clone(&next_hops),
                    )
                })
                .transpose()
                .map_err(std::io::Error::other)?;

            let rendezvous_dial: Option<(SocketAddr, [u8; 32])> =
                match (&rendezvous_key, &rendezvous_addr) {
                    (Some(k), Some(a)) => {
                        let r_pk: [u8; 32] = hex::decode(k)
                            .ok()
                            .and_then(|v| v.try_into().ok())
                            .ok_or_else(|| {
                                std::io::Error::new(
                                    std::io::ErrorKind::InvalidInput,
                                    "--rendezvous-key must be 32-byte hex",
                                )
                            })?;
                        let r_addr: SocketAddr = a.parse().map_err(|_| {
                            std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                "--rendezvous-addr must be ip:port",
                            )
                        })?;
                        Some((r_addr, r_pk))
                    }
                    (Some(_), None) | (None, Some(_)) => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "--rendezvous-key and --rendezvous-addr must be set together",
                        ));
                    }
                    (None, None) => None,
                };

            let listen_addr = parse_listen_addr(&listen_host, listen_port)?;
            let static_key = crypto_gotham_relay::StaticKey::new(&sk);

            tokio::select! {
                res = async {
                    if let Some((r_addr, r_pk)) = rendezvous_dial {
                        crypto_gotham_relay::transport::run_rendezvous_relay_shared(
                            r_addr, r_pk, static_key, Arc::clone(&relay), mailbox_delivery,
                            Arc::clone(&next_hops),
                        )
                        .await
                    } else {
                        info!(port = listen_addr.port(), "binding QUIC listener");
                        crypto_gotham_relay::transport::run_relay_listener_with_limits(
                            listen_addr, static_key, Arc::clone(&relay),
                            crypto_gotham_relay::transport::RelayServices {
                                delivery: mailbox_delivery,
                                mailbox: mailbox_handle.clone(),
                                gossip: gossip_service,
                                rendezvous_queriers: Some(rendezvous_queriers),
                                next_hops: Arc::clone(&next_hops),
                            },
                            serve_limits(
                                max_connections,
                                max_connections_per_source,
                                max_connections_per_site,
                            ),
                        )
                        .await
                    }
                } => {
                    if let Err(e) = res {
                        warn!(error = %e.kind(), "relay exited with error");
                    }
                }
                _ = shutdown_signal() => {
                    info!("shutdown signal received (SIGINT/SIGTERM)");
                }
            }

            if let (Some(handle), Some(path)) = (&mailbox_handle, &mailbox_store) {
                persist_in_background(Arc::clone(handle), path.clone(), "on shutdown").await;
            }

            if let Some(path) = &next_hops_store {
                if let Err(e) = next_hops.save_if_changed(path, &mut String::new()) {
                    warn!(error = %e, "could not keep the known next hops on shutdown");
                }
            }

            match relay.lock().await.persist_replay() {
                Some(Ok(n)) => info!(entries = n, "replay cache persisted on shutdown"),
                Some(Err(e)) => warn!(error = %e, "could not persist the replay cache on shutdown"),
                None => {}
            }

            Ok(())
        }

        Cmd::SignDirectory {
            authority_key,
            relays,
            output,
            valid_secs,
        } => {
            let auth_bytes = read_ed25519_seed(&authority_key)?;
            let signing_key = SigningKey::from_bytes(&auth_bytes);

            let raw = std::fs::read_to_string(&relays)?;
            let entries: Vec<RelayJsonEntry> = serde_json::from_str(&raw).map_err(|e| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, format!("relays JSON: {e}"))
            })?;
            if entries.len() < 3 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "need at least 3 relays for a working mixnet",
                ));
            }

            let mut descriptors = Vec::with_capacity(entries.len());
            for (i, e) in entries.iter().enumerate() {
                let tier = match e.capabilities.as_str() {
                    "entry" => RelayTier::Entry,
                    "mix" => RelayTier::Mix,
                    "exit" => RelayTier::Exit,
                    "all" | "" => match i % 3 {
                        0 => RelayTier::Entry,
                        1 => RelayTier::Mix,
                        _ => RelayTier::Exit,
                    },
                    other => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("unknown capability `{other}` — use entry|mix|exit|all"),
                        ))
                    }
                };
                descriptors.push(RelayDescriptor {
                    id_pubkey_hex: e.node_id_hex.clone(),
                    kem_pubkey_hex: e.node_id_hex.clone(),
                    addr: e.addr.clone(),
                    tier,
                    country: e.country.clone(),
                    asn: e.asn,
                    operator: e.operator.clone(),
                    uptime_pct: Some(100.0),
                    mailbox: e.mailbox,
                    rendezvous: None,
                    rendezvous_capable: false,
                });
            }

            let doc = DirectoryDoc::new(descriptors, Duration::from_secs(valid_secs))
                .map_err(|e| std::io::Error::other(format!("DirectoryDoc::new: {e:?}")))?;
            let signed = SignedDirectory::sign(doc, &signing_key)
                .map_err(|e| std::io::Error::other(format!("SignedDirectory::sign: {e:?}")))?;
            let json = signed
                .to_json_pretty()
                .map_err(|e| std::io::Error::other(format!("to_json_pretty: {e:?}")))?;
            std::fs::write(&output, json)?;
            info!(
                relays = entries.len(),
                valid_secs,
                "wrote signed directory to {}",
                output.display()
            );
            Ok(())
        }
    }
}

#[derive(Debug, Deserialize)]
struct RelayJsonEntry {
    node_id_hex: String,
    addr: String,
    #[serde(default)]
    capabilities: String,
    #[serde(default)]
    country: Option<String>,
    #[serde(default)]
    asn: Option<u32>,
    #[serde(default)]
    operator: Option<String>,
    #[serde(default)]
    mailbox: bool,
}

fn read_ed25519_seed(path: &PathBuf) -> std::io::Result<[u8; 32]> {
    let raw = std::fs::read(path)?;
    let trimmed: Vec<u8> = if raw
        .iter()
        .all(|b| b.is_ascii_hexdigit() || b.is_ascii_whitespace())
    {
        let s = std::str::from_utf8(&raw)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "non-utf8"))?
            .trim();
        hex::decode(s).map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, format!("bad hex: {e}"))
        })?
    } else {
        raw
    };
    if trimmed.len() != 32 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "authority key must be 32 bytes (or 64 hex chars)",
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&trimmed);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn help_texts(command: &clap::Command) -> Vec<String> {
        let mut texts: Vec<String> = [command.get_about(), command.get_long_about()]
            .into_iter()
            .chain(
                command
                    .get_arguments()
                    .flat_map(|a| [a.get_help(), a.get_long_help()]),
            )
            .flatten()
            .map(ToString::to_string)
            .collect();
        for sub in command.get_subcommands() {
            texts.extend(help_texts(sub));
        }
        texts
    }

    fn naming_an_old_product(texts: Vec<String>) -> Vec<String> {
        texts
            .into_iter()
            .filter(|text| {
                text.replace("Gotham-Enroll-MAC", "")
                    .split_whitespace()
                    .filter(|token| !token.contains("LicenseRef-"))
                    .flat_map(|token| token.split(|c: char| !c.is_ascii_alphanumeric()))
                    .any(|word| word == "Gotham" || word == "Crypto")
            })
            .collect()
    }

    #[test]
    fn the_help_names_the_amon_network_and_the_app_that_trusts_its_directory() {
        use clap::CommandFactory as _;
        let cli = Cli::command();
        assert_eq!(
            cli.get_about().map(ToString::to_string).as_deref(),
            Some("Amon network relay")
        );
        let sign = cli
            .find_subcommand("sign-directory")
            .and_then(|c| c.get_about())
            .map(ToString::to_string)
            .unwrap_or_default();
        assert!(
            sign.ends_with("a `gotham-bootstrap.json` that each Amon Messenger app trusts"),
            "{sign}"
        );
        let old = naming_an_old_product(help_texts(&cli));
        assert!(
            old.is_empty(),
            "the help still names Gotham or Crypto: {old:?}"
        );
    }

    #[test]
    fn listen_addr_accepts_v4_v6_and_all_interfaces() {
        let v4 = parse_listen_addr("203.0.113.7", 443).unwrap();
        assert_eq!(v4.to_string(), "203.0.113.7:443");

        let any = parse_listen_addr("::", 5223).unwrap();
        assert!(any.ip().is_unspecified());
        assert_eq!(any.port(), 5223);

        let v6 = parse_listen_addr("2001:db8::1", 443).unwrap();
        assert_eq!(v6.port(), 443);
    }

    #[test]
    fn listen_addr_rejects_hostnames() {
        assert!(parse_listen_addr("relay.example.com", 443).is_err());
        assert!(parse_listen_addr("", 443).is_err());
    }

    fn replay_and_header_settings(extra: &[&str]) -> (u64, bool, bool) {
        let mut argv = vec!["gotham-relay", "run", "--key-file", "k"];
        argv.extend_from_slice(extra);
        match Cli::try_parse_from(argv).unwrap().cmd {
            Cmd::Run {
                replay_ttl_secs,
                strict_header_v3,
                refuse_unstamped_surb_fetch,
                ..
            } => (
                replay_ttl_secs,
                strict_header_v3,
                refuse_unstamped_surb_fetch,
            ),
            _ => unreachable!("`run` parses to Cmd::Run"),
        }
    }

    #[test]
    fn a_relay_started_without_a_flag_remembers_a_packet_for_a_day() {
        assert_eq!(replay_and_header_settings(&[]), (86_400, false, false));
    }

    #[test]
    fn the_unit_of_the_repository_keeps_a_day_of_packets_and_refuses_the_old_header() {
        let unit = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../infra/systemd/crypto-gotham-relay.service"),
        )
        .unwrap();
        let start = unit.find("gotham-relay run").unwrap();
        let command: Vec<&str> = unit[start..]
            .lines()
            .map_while(|line| line.strip_suffix('\\'))
            .flat_map(str::split_whitespace)
            .collect();
        let value = |flag: &str| {
            command
                .iter()
                .position(|word| *word == flag)
                .map(|at| command[at + 1])
        };
        let mut flags = vec!["--replay-ttl-secs", value("--replay-ttl-secs").unwrap()];
        flags.extend(command.iter().filter(|word| **word == "--strict-header-v3"));
        assert_eq!(replay_and_header_settings(&flags), (86_400, true, false));
    }

    fn run_limits(extra: &[&str]) -> crypto_gotham_relay::limits::ServeLimits {
        let mut argv = vec!["gotham-relay", "run", "--key-file", "k"];
        argv.extend_from_slice(extra);
        match Cli::try_parse_from(argv).unwrap().cmd {
            Cmd::Run {
                max_connections,
                max_connections_per_source,
                max_connections_per_site,
                ..
            } => serve_limits(
                max_connections,
                max_connections_per_source,
                max_connections_per_site,
            ),
            _ => unreachable!("`run` parses to Cmd::Run"),
        }
    }

    #[test]
    fn the_connection_caps_default_to_what_every_relay_has_run_with() {
        assert_eq!(
            run_limits(&[]),
            crypto_gotham_relay::limits::ServeLimits::default()
        );
    }

    #[test]
    fn an_operator_can_raise_the_connection_caps_for_a_large_shared_address() {
        let limits = run_limits(&[
            "--max-connections",
            "20000",
            "--max-connections-per-source",
            "900",
            "--max-connections-per-site",
            "1800",
        ]);
        assert_eq!(limits.max_connections, 20_000);
        assert_eq!(limits.max_per_source, 900);
        assert_eq!(limits.max_per_site, 1800);
        assert_eq!(
            limits.max_handshakes,
            crypto_gotham_relay::limits::ServeLimits::default().max_handshakes
        );
    }

    #[test]
    fn a_connection_cap_of_zero_is_refused_at_the_command_line() {
        for flag in [
            "--max-connections",
            "--max-connections-per-source",
            "--max-connections-per-site",
        ] {
            assert!(
                Cli::try_parse_from(["gotham-relay", "run", "--key-file", "k", flag, "0"]).is_err(),
                "{flag} 0 would close every connection"
            );
        }
    }

    const MIB: u64 = 1 << 20;

    #[test]
    fn the_mailbox_is_sized_from_the_machines_memory_and_never_beyond_what_it_has_always_been() {
        assert_eq!(default_mailbox_bytes(None), DEFAULT_STORE_BYTES);
        assert_eq!(
            default_mailbox_bytes(Some(6 * 1024 * MIB)),
            DEFAULT_STORE_BYTES
        );
        assert_eq!(default_mailbox_bytes(Some(u64::MAX)), DEFAULT_STORE_BYTES);
        assert_eq!(default_mailbox_bytes(Some(1024 * MIB)), 128 * MIB as usize);
        assert_eq!(default_mailbox_bytes(Some(512 * MIB)), 64 * MIB as usize);
        assert_eq!(
            default_mailbox_bytes(Some(64 * MIB)),
            32 * MIB as usize,
            "a store smaller than 32 MiB would not hold a file in transit"
        );
    }

    #[test]
    fn the_machines_memory_is_read_from_the_kernels_listing() {
        assert_eq!(
            parse_meminfo_total("MemTotal:       16384000 kB\nMemFree:  100 kB\n"),
            Some(16_384_000 * 1024)
        );
        assert_eq!(parse_meminfo_total("MemFree: 100 kB\n"), None);
        assert_eq!(parse_meminfo_total("MemTotal: lots\n"), None);
        assert_eq!(parse_meminfo_total(""), None);
    }

    #[test]
    fn an_operators_ceiling_beats_the_memory_default_and_every_other_ceiling_follows() {
        let ram = Some(1024 * MIB);
        let by_memory = mailbox_policy(None, None, None, ram);
        assert!(by_memory.keep_waiting_mail);
        assert_eq!(by_memory.max_total_bytes, 128 * MIB as usize);
        assert!(by_memory.max_total_msgs < MailboxPolicy::default().max_total_msgs);
        assert!(by_memory.max_bytes_per_source * 8 <= by_memory.max_total_bytes);

        let by_operator = mailbox_policy(Some(2048 * MIB), None, None, ram);
        assert_eq!(by_operator.max_total_bytes, 2048 * MIB as usize);

        let fine = mailbox_policy(None, Some(5000), Some(300), ram);
        assert_eq!(fine.max_total_bytes, 128 * MIB as usize);
        assert_eq!(fine.max_total_msgs, 5000);
        assert_eq!(fine.max_mailboxes, 300);
        assert_eq!(fine.max_entries_per_source, 62);
    }

    fn run_mailbox_ceilings(extra: &[&str]) -> Result<[Option<u64>; 3], clap::Error> {
        let mut argv = vec!["gotham-relay", "run", "--key-file", "k"];
        argv.extend_from_slice(extra);
        match Cli::try_parse_from(argv)?.cmd {
            Cmd::Run {
                mailbox_max_bytes,
                mailbox_max_messages,
                mailbox_max_mailboxes,
                ..
            } => Ok([
                mailbox_max_bytes,
                mailbox_max_messages,
                mailbox_max_mailboxes,
            ]),
            _ => unreachable!("`run` parses to Cmd::Run"),
        }
    }

    #[test]
    fn the_mailbox_ceilings_are_set_at_the_command_line() {
        assert_eq!(run_mailbox_ceilings(&[]).unwrap(), [None, None, None]);
        assert_eq!(
            run_mailbox_ceilings(&[
                "--mailbox-max-bytes",
                "134217728",
                "--mailbox-max-messages",
                "1000",
                "--mailbox-max-mailboxes",
                "50",
            ])
            .unwrap(),
            [Some(134_217_728), Some(1000), Some(50)]
        );
        for refused in [
            ["--mailbox-max-bytes", "1000"],
            ["--mailbox-max-messages", "0"],
            ["--mailbox-max-mailboxes", "0"],
        ] {
            assert!(run_mailbox_ceilings(&refused).is_err(), "{refused:?}");
        }
    }

    fn scratch(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "gotham-relay-{name}-{}.msgpack",
            std::process::id()
        ))
    }

    fn mailbox_with_mail(mailboxes: u8, per_mailbox: u8) -> Mailbox {
        let mut mb = Mailbox::with_defaults();
        let now = now_unix();
        for n in 0..mailboxes {
            for k in 0..per_mailbox {
                let len = crypto_gotham::sealed::MIN_ENVELOPE_LEN + usize::from(k);
                mb.deposit([n; 32], vec![0x80 | n; len], now, 3600 * (u64::from(k) + 1))
                    .unwrap();
            }
        }
        mb
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_mailbox_written_to_disk_is_the_file_every_release_has_written_and_reads_back() {
        let path = scratch("roundtrip");
        let mb = mailbox_with_mail(30, 3);
        let expected = rmp_serde::to_vec_named(&mb.snapshot()).unwrap();
        let handle = Arc::new(Mutex::new(mb));
        persist_in_background(Arc::clone(&handle), path.clone(), "test").await;
        assert_eq!(std::fs::read(&path).unwrap(), expected);
        assert!(!temporary_snapshot(&path).exists());

        let back = load_mailbox(Some(&path), MailboxPolicy::default());
        assert_eq!(back.total(), 90);
        assert_eq!(back.mailbox_count(), 30);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_snapshot_is_written_while_the_mailbox_keeps_taking_deposits() {
        let path = scratch("concurrent");
        let handle = Arc::new(Mutex::new(mailbox_with_mail(200, 20)));
        let writer = {
            let (handle, path) = (Arc::clone(&handle), path.clone());
            tokio::task::spawn_blocking(move || persist_mailbox(&path, &handle))
        };
        let now = now_unix();
        for n in 0..200u32 {
            let mut id = [0xEE; 32];
            id[..4].copy_from_slice(&n.to_le_bytes());
            handle
                .lock()
                .await
                .deposit(
                    id,
                    vec![7; crypto_gotham::sealed::MIN_ENVELOPE_LEN],
                    now,
                    3600,
                )
                .unwrap();
            tokio::task::yield_now().await;
        }
        writer.await.unwrap().unwrap();
        let back = load_mailbox(Some(&path), MailboxPolicy::default());
        assert!(back.total() >= 4000, "{}", back.total());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_snapshot_taken_at_shutdown_never_meets_the_periodic_one_in_the_same_file() {
        let path = scratch("two-writers");
        let handle = Arc::new(Mutex::new(mailbox_with_mail(200, 20)));
        let writers: Vec<_> = ["periodic", "on shutdown"]
            .into_iter()
            .map(|when| {
                let (handle, path) = (Arc::clone(&handle), path.clone());
                std::thread::spawn(move || {
                    for n in 0..30 {
                        persist_mailbox(&path, &handle)
                            .unwrap_or_else(|e| panic!("{when} snapshot {n}: {e}"));
                    }
                })
            })
            .collect();
        for writer in writers {
            writer
                .join()
                .expect("a relay stopped during its periodic snapshot keeps the waiting mail");
        }
        assert_eq!(
            load_mailbox(Some(&path), MailboxPolicy::default()).total(),
            4000
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn the_mailbox_and_the_replay_cache_never_write_through_the_same_temporary_file() {
        let state = Path::new("/var/lib/gotham-relay-mix");
        for (store, replay) in [
            ("mailbox.bin", "replay.bin"),
            ("relay.mailbox", "relay.replay"),
            ("mailbox", "mailbox.replay"),
        ] {
            let (store, replay) = (state.join(store), state.join(replay));
            assert_ne!(
                temporary_snapshot(&store),
                crypto_gotham_relay::replay::persist::temporary_path(&replay)
            );
            assert_ne!(set_aside_as(&store, "corrupt"), store);
        }
    }

    #[test]
    fn a_snapshot_written_under_larger_ceilings_is_cut_to_the_ones_this_relay_runs_with() {
        let path = scratch("cut");
        let handle = Mutex::new(mailbox_with_mail(30, 3));
        persist_mailbox(&path, &handle).unwrap();
        let small = MailboxPolicy::sized(MailboxLimits {
            bytes: 1 << 30,
            messages: 40,
            mailboxes: 15,
        });
        let back = load_mailbox(Some(&path), small);
        assert!(back.total() <= 40 && back.mailbox_count() <= 15);
        assert!(back.total() > 0);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_snapshot_that_cannot_be_decoded_is_kept_aside_and_never_written_over() {
        let path = scratch("corrupt");
        let aside = set_aside_as(&path, "corrupt");
        let _ = std::fs::remove_file(&aside);
        std::fs::write(&path, b"\xc1 not a snapshot").unwrap();
        let mb = load_mailbox(Some(&path), MailboxPolicy::default());
        assert_eq!(mb.total(), 0);
        assert!(!path.exists(), "the next snapshot must not overwrite it");
        assert_eq!(std::fs::read(&aside).unwrap(), b"\xc1 not a snapshot");
        let _ = std::fs::remove_file(&aside);
    }

    #[test]
    fn a_snapshot_that_cannot_be_written_leaves_nothing_behind() {
        let path = std::env::temp_dir()
            .join(format!("gotham-relay-no-such-dir-{}", std::process::id()))
            .join("mailbox.msgpack");
        let handle = Mutex::new(mailbox_with_mail(3, 3));
        assert!(persist_mailbox(&path, &handle).is_err());
        assert!(!path.exists() && !temporary_snapshot(&path).exists());
    }

    #[test]
    fn a_mailbox_host_without_its_snapshot_serves_no_fetch_issued_before_it_started() {
        let missing = std::env::temp_dir().join(format!(
            "gotham-relay-no-mailbox-store-{}.msgpack",
            std::process::id()
        ));
        for path in [None, Some(&missing)] {
            let mut mb = load_mailbox(path, MailboxPolicy::default());
            let now = now_unix();
            assert_eq!(
                mb.admit_surb_fetch(
                    &[1u8; 32],
                    &[2u8; 32],
                    crypto_gotham::mailbox::surb_issue_minute(now),
                    now
                ),
                Err(crypto_gotham::mailbox::SurbFetchRefusal::Replayed),
                "{path:?}: a fetch the previous run may have served is refused after a restart"
            );
        }
    }

    #[test]
    fn the_enrollment_token_can_come_from_a_file_the_service_alone_reads() {
        for args in [
            &["--enroll-token-file", "enroll.token"][..],
            &[
                "--enroll-token-file",
                "enroll.token",
                "--enroll-token",
                "inline",
            ][..],
        ] {
            let mut argv = vec!["gotham-relay", "run", "--key-file", "relay.key"];
            argv.extend_from_slice(args);
            let parsed = Cli::try_parse_from(argv);
            assert!(
                parsed.is_ok(),
                "a token left in the environment must not stop the relay: {:?}",
                parsed.err()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_token_file_every_local_user_can_read_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("gotham-token-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("enroll.token");
        std::fs::write(&path, "  tok-0123456789abcdef0123456789abcdef  \nignored\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(
            read_enroll_token_file(&path).unwrap(),
            "tok-0123456789abcdef0123456789abcdef"
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            read_enroll_token_file(&path).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&path, "\n").unwrap();
        assert!(read_enroll_token_file(&path).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
