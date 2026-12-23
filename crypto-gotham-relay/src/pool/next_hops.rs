// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
// Copyright (C) 2026 0x9Angel.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crypto_gotham::enroll::is_public_address;
use tracing::warn;

pub const UNPROVEN_WINDOW: Duration = Duration::from_secs(60);
pub const UNPROVEN_PER_ADDRESS: u32 = 6;
pub const UNPROVEN_PER_ADDRESS_ALL_SOURCES: u32 = 60;
pub const UNPROVEN_PER_SOURCE: u32 = 30;
pub const UNPROVEN_TOTAL: u32 = 240;
const PROVEN_TTL: Duration = Duration::from_secs(24 * 3600);
const PROVEN_CAP: usize = 1024;
const PROVEN_PER_HOST: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    NotPublic,
    OwnAddress,
    OverBudget,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RefusedHops {
    pub not_public: u64,
    pub own_address: u64,
    pub over_budget: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reach {
    Public,
    PublicOrSameHost,
    AnyUnicast,
}

#[derive(Debug, Default)]
struct State {
    own: Vec<SocketAddr>,
    refused: RefusedHops,
    proven: HashMap<SocketAddr, Instant>,
    spent: Spent,
}

#[derive(Debug, Default)]
struct Spent {
    since: Option<Instant>,
    total: u32,
    by_address: HashMap<(Option<IpAddr>, IpAddr), u32>,
    by_address_all: HashMap<IpAddr, u32>,
    by_source: HashMap<IpAddr, u32>,
}

#[derive(Debug)]
pub struct NextHops {
    reach: Reach,
    state: Mutex<State>,
}

impl Default for NextHops {
    fn default() -> Self {
        Self::within(Reach::PublicOrSameHost)
    }
}

fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

fn is_unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.octets()[0] != 0 && !v4.is_multicast() && !v4.is_broadcast(),
        IpAddr::V6(v6) => {
            !v6.is_unspecified() && !v6.is_multicast() && v6.to_ipv4_mapped().is_none()
        }
    }
}

fn host_of(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & (u128::MAX << 80)).into()),
    }
}

fn is_6to4(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if v6.segments()[0] == 0x2002)
}

impl NextHops {
    fn within(reach: Reach) -> Self {
        Self {
            reach,
            state: Mutex::default(),
        }
    }

    #[must_use]
    pub fn public_only() -> Self {
        Self::within(Reach::Public)
    }

    #[must_use]
    pub fn any_unicast() -> Self {
        Self::within(Reach::AnyUnicast)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn add_own(&self, addr: SocketAddr) {
        let addr = canonical(addr);
        let mut state = self.lock();
        if !addr.ip().is_unspecified() && !state.own.contains(&addr) {
            state.own.push(addr);
        }
    }

    fn reaches(&self, addr: SocketAddr, named_by: Option<IpAddr>) -> bool {
        let ip = addr.ip();
        if addr.port() == 0 || !is_unicast(ip) {
            return false;
        }
        if is_public_address(ip) && !is_6to4(ip) {
            return true;
        }
        match self.reach {
            Reach::Public => false,
            Reach::PublicOrSameHost => {
                ip.is_loopback() && named_by.is_some_and(|from| from.to_canonical().is_loopback())
            }
            Reach::AnyUnicast => true,
        }
    }

    pub fn check(&self, addr: SocketAddr, named_by: Option<IpAddr>) -> Result<(), Refusal> {
        let mut state = self.lock();
        if !self.reaches(addr, named_by) {
            state.refused.not_public = state.refused.not_public.saturating_add(1);
            return Err(Refusal::NotPublic);
        }
        if state.own.contains(&canonical(addr)) {
            state.refused.own_address = state.refused.own_address.saturating_add(1);
            return Err(Refusal::OwnAddress);
        }
        Ok(())
    }

    pub fn check_reply(&self, addr: SocketAddr, named_by: Option<IpAddr>) -> Result<(), Refusal> {
        if self.reaches(addr, named_by) {
            return Ok(());
        }
        let mut state = self.lock();
        state.refused.not_public = state.refused.not_public.saturating_add(1);
        Err(Refusal::NotPublic)
    }

    pub fn admit_dial(&self, addr: SocketAddr, source: Option<IpAddr>) -> Result<(), Refusal> {
        self.admit_dial_at(addr, source, Instant::now())
    }

    fn admit_dial_at(
        &self,
        addr: SocketAddr,
        source: Option<IpAddr>,
        now: Instant,
    ) -> Result<(), Refusal> {
        let addr = canonical(addr);
        let source = source.map(|ip| ip.to_canonical());
        let mut state = self.lock();
        if state
            .proven
            .get(&addr)
            .is_some_and(|seen| now.saturating_duration_since(*seen) < PROVEN_TTL)
        {
            return Ok(());
        }
        let spent = &mut state.spent;
        if spent
            .since
            .is_none_or(|since| now.saturating_duration_since(since) >= UNPROVEN_WINDOW)
        {
            *spent = Spent {
                since: Some(now),
                ..Spent::default()
            };
        }
        let at_address = spent
            .by_address
            .get(&(source, addr.ip()))
            .copied()
            .unwrap_or(0);
        let at_address_all = spent.by_address_all.get(&addr.ip()).copied().unwrap_or(0);
        let from_source = source
            .and_then(|ip| spent.by_source.get(&ip).copied())
            .unwrap_or(0);
        if spent.total >= UNPROVEN_TOTAL
            || at_address >= UNPROVEN_PER_ADDRESS
            || at_address_all >= UNPROVEN_PER_ADDRESS_ALL_SOURCES
            || from_source >= UNPROVEN_PER_SOURCE
        {
            state.refused.over_budget = state.refused.over_budget.saturating_add(1);
            return Err(Refusal::OverBudget);
        }
        spent.total += 1;
        spent.by_address.insert((source, addr.ip()), at_address + 1);
        spent.by_address_all.insert(addr.ip(), at_address_all + 1);
        if let Some(ip) = source {
            spent.by_source.insert(ip, from_source + 1);
        }
        Ok(())
    }

    pub fn handshaken(&self, addr: SocketAddr, source: Option<IpAddr>) {
        self.handshaken_at(addr, source, Instant::now());
    }

    fn handshaken_at(&self, addr: SocketAddr, source: Option<IpAddr>, now: Instant) {
        let addr = canonical(addr);
        let mut state = self.lock();
        let was_proven = state
            .proven
            .get(&addr)
            .is_some_and(|seen| now.saturating_duration_since(*seen) < PROVEN_TTL);
        if !was_proven {
            let spent = &mut state.spent;
            spent.total = spent.total.saturating_sub(1);
            let source = source.map(|ip| ip.to_canonical());
            if let Some(n) = spent.by_address.get_mut(&(source, addr.ip())) {
                *n = n.saturating_sub(1);
            }
            if let Some(n) = spent.by_address_all.get_mut(&addr.ip()) {
                *n = n.saturating_sub(1);
            }
            if let Some(n) = source.and_then(|ip| spent.by_source.get_mut(&ip)) {
                *n = n.saturating_sub(1);
            }
        }
        if !state.proven.contains_key(&addr) {
            let host = host_of(addr.ip());
            let of_host = |other: &SocketAddr| host_of(other.ip()) == host;
            let crowded = state.proven.keys().filter(|a| of_host(a)).count() >= PROVEN_PER_HOST;
            if crowded || state.proven.len() >= PROVEN_CAP {
                let oldest = state
                    .proven
                    .iter()
                    .filter(|(a, _)| !crowded || of_host(a))
                    .min_by_key(|(_, seen)| **seen)
                    .map(|(a, _)| *a);
                if let Some(oldest) = oldest {
                    state.proven.remove(&oldest);
                }
            }
        }
        state.proven.insert(addr, now);
    }

    pub fn take_refused(&self) -> RefusedHops {
        std::mem::take(&mut self.lock().refused)
    }
}

pub fn spawn_refusal_report(hops: &Arc<NextHops>, every: Duration) {
    let every = every.max(Duration::from_millis(1));
    let hops = Arc::downgrade(hops);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tick.tick().await;
        loop {
            tick.tick().await;
            let Some(hops) = hops.upgrade() else {
                return;
            };
            let refused = hops.take_refused();
            if refused != RefusedHops::default() {
                warn!(
                    not_public = refused.not_public,
                    own_address = refused.own_address,
                    over_budget = refused.over_budget,
                    window_secs = every.as_secs(),
                    "next hops were refused: a packet, a reply block or a gossip peer named an \
                     address that is not public or this relay's own, or too many addresses that \
                     never completed a handshake were being dialled"
                );
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn from(s: &str) -> Option<IpAddr> {
        Some(s.parse().unwrap())
    }

    const STRANGER: &str = "81.2.69.142";

    const FLEET: [&str; 5] = [
        "144.24.205.188:9101",
        "84.235.232.196:9102",
        "84.235.233.41:9102",
        "84.235.228.107:9102",
        "84.235.233.41:9103",
    ];

    #[test]
    fn a_relay_reaches_public_unicast_addresses_and_no_other() {
        let hops = NextHops::public_only();
        for relay in FLEET
            .iter()
            .chain(&["1.1.1.1:443", "172.32.0.1:1", "[2a01:e0a:1::1]:443"])
        {
            assert_eq!(hops.check(at(relay), from(STRANGER)), Ok(()), "{relay}");
        }
        let elsewhere = [
            "0.0.0.0:443",
            "0.1.2.3:443",
            "10.0.0.1:443",
            "100.64.0.1:443",
            "100.100.100.200:80",
            "127.0.0.1:53",
            "127.8.9.10:443",
            "169.254.169.254:80",
            "172.16.5.4:443",
            "172.31.255.254:443",
            "192.0.0.8:443",
            "192.0.2.7:443",
            "192.88.99.1:443",
            "192.168.1.1:443",
            "198.18.0.1:443",
            "198.51.100.7:443",
            "203.0.113.7:443",
            "224.0.0.251:5353",
            "239.255.255.250:1900",
            "240.0.0.1:443",
            "255.255.255.255:443",
            "84.235.232.196:0",
            "[::]:443",
            "[::1]:443",
            "[::ffff:127.0.0.1]:443",
            "[::ffff:10.0.0.1]:443",
            "[::ffff:84.235.232.196]:9102",
            "[2001:db8::1]:443",
            "[2002:7f00:1::1]:443",
            "[2002:54eb:e8c4::1]:443",
            "[64:ff9b::a00:1]:443",
            "[fd00:ec2::254]:80",
            "[fe80::1]:443",
            "[ff02::fb]:5353",
        ];
        for nowhere in elsewhere {
            for named_by in [from(STRANGER), from("127.0.0.1"), None] {
                assert_eq!(
                    hops.check(at(nowhere), named_by),
                    Err(Refusal::NotPublic),
                    "{nowhere} named by {named_by:?}"
                );
            }
        }
        assert_eq!(
            hops.take_refused(),
            RefusedHops {
                not_public: 3 * elsewhere.len() as u64,
                ..RefusedHops::default()
            }
        );
        assert_eq!(
            hops.take_refused(),
            RefusedHops::default(),
            "a report empties the tally it reported"
        );
    }

    #[test]
    fn a_relay_never_reaches_itself_but_reaches_the_other_relay_of_its_machine() {
        for hops in [NextHops::public_only(), NextHops::any_unicast()] {
            hops.add_own(at("84.235.233.41:9102"));
            hops.add_own(at("[::ffff:84.235.233.41]:9102"));
            hops.add_own(at("0.0.0.0:9102"));
            assert_eq!(
                hops.check(at("84.235.233.41:9102"), from(STRANGER)),
                Err(Refusal::OwnAddress)
            );
            assert_eq!(
                hops.check(at("84.235.233.41:9103"), from(STRANGER)),
                Ok(()),
                "two relays of the fleet share this address"
            );
            assert_eq!(hops.take_refused().own_address, 1);
        }
    }

    #[test]
    fn a_reply_block_may_start_at_the_host_that_ships_it_and_nowhere_inside() {
        let hops = NextHops::public_only();
        hops.add_own(at(FLEET[0]));
        assert_eq!(hops.check_reply(at(FLEET[0]), None), Ok(()));
        assert_eq!(
            hops.check_reply(at("169.254.169.254:80"), None),
            Err(Refusal::NotPublic)
        );
    }

    #[test]
    fn a_test_network_may_use_any_unicast_address() {
        let hops = NextHops::any_unicast();
        for inside in [
            "127.0.0.1:9101",
            "10.0.0.1:443",
            "169.254.7.7:443",
            "192.0.2.7:443",
            "[::1]:443",
            "[fd00::7]:443",
        ] {
            assert_eq!(hops.check(at(inside), from(STRANGER)), Ok(()), "{inside}");
        }
        for nowhere in [
            "0.0.0.0:443",
            "0.1.2.3:443",
            "224.0.0.251:5353",
            "255.255.255.255:443",
            "10.0.0.1:0",
            "[::]:443",
            "[::ffff:10.0.0.1]:443",
            "[ff02::fb]:5353",
        ] {
            assert_eq!(
                hops.check(at(nowhere), from(STRANGER)),
                Err(Refusal::NotPublic),
                "{nowhere}"
            );
        }
    }

    #[test]
    fn a_packet_sent_from_this_machine_may_stay_on_it_unless_the_relay_is_told_public_only() {
        let library = NextHops::default();
        for local in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            assert_eq!(library.check(at("127.0.0.1:9101"), from(local)), Ok(()));
            assert_eq!(
                library.check(at("10.0.0.1:443"), from(local)),
                Err(Refusal::NotPublic),
                "nothing but the machine itself"
            );
            assert_eq!(
                NextHops::public_only().check(at("127.0.0.1:9101"), from(local)),
                Err(Refusal::NotPublic),
                "behind a proxy of the same machine, every sender looks local"
            );
        }
        for elsewhere in [from(STRANGER), from("192.168.1.7"), None] {
            assert_eq!(
                library.check(at("127.0.0.1:9101"), elsewhere),
                Err(Refusal::NotPublic)
            );
        }
    }

    #[test]
    fn a_sender_that_spends_an_address_leaves_it_to_the_others_up_to_a_ceiling() {
        let hops = NextHops::public_only();
        let start = Instant::now();
        let victim = at("93.184.216.34:443");
        for _ in 0..UNPROVEN_PER_ADDRESS {
            assert_eq!(hops.admit_dial_at(victim, from(STRANGER), start), Ok(()));
        }
        assert_eq!(
            hops.admit_dial_at(victim, from(STRANGER), start),
            Err(Refusal::OverBudget)
        );
        assert_eq!(hops.admit_dial_at(victim, from("8.8.8.8"), start), Ok(()));
        let admitted = (0..200)
            .filter(|n| {
                let sender = from(&format!("9.9.{}.{}", n / 100, n % 100));
                hops.admit_dial_at(victim, sender, start).is_ok()
            })
            .count();
        assert_eq!(
            admitted as u32,
            UNPROVEN_PER_ADDRESS_ALL_SOURCES - UNPROVEN_PER_ADDRESS - 1
        );
    }

    #[test]
    fn an_address_never_handshaken_is_dialled_a_few_times_a_window_and_a_proven_one_freely() {
        let hops = NextHops::public_only();
        let start = Instant::now();
        let victim = at("93.184.216.34:443");
        for n in 0..UNPROVEN_PER_ADDRESS {
            let port = at(&format!("93.184.216.34:{}", 1000 + n));
            assert_eq!(hops.admit_dial_at(port, from(STRANGER), start), Ok(()));
        }
        assert_eq!(
            hops.admit_dial_at(victim, from(STRANGER), start),
            Err(Refusal::OverBudget),
            "changing the port buys nothing"
        );
        assert_eq!(hops.take_refused().over_budget, 1);
        assert_eq!(
            hops.admit_dial_at(victim, None, start + UNPROVEN_WINDOW),
            Ok(())
        );

        let relay = at(FLEET[2]);
        for _ in 0..1000 {
            assert_eq!(hops.admit_dial_at(relay, from(STRANGER), start), Ok(()));
            hops.handshaken_at(relay, from(STRANGER), start);
        }
    }

    #[test]
    fn one_sender_cannot_spend_what_the_others_need_to_reach_a_new_relay() {
        let hops = NextHops::public_only();
        let start = Instant::now();
        let silent = |n: u32| at(&format!("93.184.{}.{}:443", n / 250, 1 + n % 250));
        let admitted = (0..1000)
            .filter(|&n| hops.admit_dial_at(silent(n), from(STRANGER), start).is_ok())
            .count();
        assert_eq!(admitted, UNPROVEN_PER_SOURCE as usize);
        assert_eq!(
            hops.admit_dial_at(at(FLEET[0]), from("8.8.8.8"), start),
            Ok(())
        );
        let others = (0..1000u32)
            .filter(|&n| {
                let sender = from(&format!("9.9.{}.{}", n / 250, n % 250));
                hops.admit_dial_at(silent(2000 + n), sender, start).is_ok()
            })
            .count();
        assert_eq!(others, (UNPROVEN_TOTAL - UNPROVEN_PER_SOURCE - 1) as usize);
    }

    #[test]
    fn one_address_cannot_push_the_fleet_out_of_the_known_relays() {
        let hops = NextHops::public_only();
        let start = Instant::now();
        for relay in FLEET {
            assert_eq!(hops.admit_dial_at(at(relay), from(STRANGER), start), Ok(()));
            hops.handshaken_at(at(relay), from(STRANGER), start);
        }
        let later = start + Duration::from_secs(1);
        for port in 2000..3100u16 {
            let own = at(&format!("{STRANGER}:{port}"));
            assert_eq!(hops.admit_dial_at(own, from(STRANGER), later), Ok(()));
            hops.handshaken_at(own, from(STRANGER), later);
        }
        for port in 2000..3100u16 {
            let own = at(&format!("[2a01:e0a:1:{port:x}::1]:443"));
            assert_eq!(hops.admit_dial_at(own, from(STRANGER), later), Ok(()));
            hops.handshaken_at(own, from(STRANGER), later);
        }
        assert_eq!(hops.lock().proven.len(), FLEET.len() + 2 * PROVEN_PER_HOST);
        let attack = start + UNPROVEN_WINDOW;
        for relay in FLEET {
            for _ in 0..=UNPROVEN_PER_ADDRESS {
                assert_eq!(
                    hops.admit_dial_at(at(relay), from("8.8.8.8"), attack),
                    Ok(()),
                    "{relay}"
                );
            }
        }
    }
}
