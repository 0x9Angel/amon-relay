// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
// Copyright (C) 2026 0x9Angel.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use crypto_gotham::source::SourceKey;
use tracing::warn;

pub const DEFAULT_MAX_CONNECTIONS: usize = 4096;
pub const DEFAULT_MAX_CONNECTIONS_PER_SOURCE: usize = 64;
pub const DEFAULT_MAX_CONNECTIONS_PER_SITE: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timeouts {
    pub handshake: Duration,
    pub idle: Duration,
    pub request: Duration,
    pub write: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            handshake: Duration::from_secs(10),
            idle: Duration::from_secs(30),
            request: Duration::from_secs(60),
            write: Duration::from_secs(30),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServeLimits {
    pub max_connections: usize,
    pub max_per_source: usize,
    pub max_per_site: usize,
    pub max_handshakes: usize,
    pub max_handshakes_per_source: usize,
    pub retry_above: usize,
    pub report_every: Duration,
    pub timeouts: Timeouts,
}

impl Default for ServeLimits {
    fn default() -> Self {
        Self {
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_per_source: DEFAULT_MAX_CONNECTIONS_PER_SOURCE,
            max_per_site: DEFAULT_MAX_CONNECTIONS_PER_SITE,
            max_handshakes: 512,
            max_handshakes_per_source: 32,
            retry_above: 64,
            report_every: Duration::from_secs(60),
            timeouts: Timeouts::default(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Refusals {
    pub over_total: u64,
    pub over_source: u64,
    pub over_site: u64,
}

impl Refusals {
    #[must_use]
    pub fn any(&self) -> bool {
        *self != Refusals::default()
    }
}

#[derive(Default)]
struct TableState {
    connections: usize,
    handshakes: usize,
    by_key: HashMap<SourceKey, usize>,
    handshakes_by_key: HashMap<SourceKey, usize>,
    refused: Refusals,
}

pub struct ConnectionTable {
    limits: ServeLimits,
    state: Mutex<TableState>,
}

pub struct HandshakeTicket {
    table: Arc<ConnectionTable>,
    key: Option<SourceKey>,
}

pub struct ConnectionTicket {
    table: Arc<ConnectionTable>,
    keys: [Option<SourceKey>; 2],
}

fn release(map: &mut HashMap<SourceKey, usize>, key: &SourceKey) {
    if let Some(n) = map.get_mut(key) {
        *n = n.saturating_sub(1);
        if *n == 0 {
            map.remove(key);
        }
    }
}

impl ConnectionTable {
    #[must_use]
    pub fn new(limits: ServeLimits) -> Arc<Self> {
        Arc::new(Self {
            limits,
            state: Mutex::new(TableState::default()),
        })
    }

    fn lock(&self) -> MutexGuard<'_, TableState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[must_use]
    pub fn pending_handshakes(&self) -> usize {
        self.lock().handshakes
    }

    pub fn take_refusals(&self) -> Refusals {
        std::mem::take(&mut self.lock().refused)
    }

    #[must_use]
    pub fn connections_from(&self, ip: IpAddr) -> usize {
        self.lock()
            .by_key
            .get(&SourceKey::of(ip))
            .copied()
            .unwrap_or(0)
    }

    #[must_use]
    pub fn begin_handshake(
        self: &Arc<Self>,
        ip: IpAddr,
        validated: bool,
    ) -> Option<HandshakeTicket> {
        let mut state = self.lock();
        if state.handshakes >= self.limits.max_handshakes {
            return None;
        }
        let key = validated.then(|| SourceKey::of(ip));
        if let Some(key) = key {
            let mine = state.handshakes_by_key.get(&key).copied().unwrap_or(0);
            if mine >= self.limits.max_handshakes_per_source {
                return None;
            }
            state.handshakes_by_key.insert(key, mine + 1);
        }
        state.handshakes += 1;
        Some(HandshakeTicket {
            table: Arc::clone(self),
            key,
        })
    }

    #[must_use]
    pub fn admit(self: &Arc<Self>, ip: IpAddr) -> Option<ConnectionTicket> {
        let keys = SourceKey::groups(ip);
        let mut state = self.lock();
        if state.connections >= self.limits.max_connections {
            state.refused.over_total = state.refused.over_total.saturating_add(1);
            return None;
        }
        for key in keys.iter().flatten() {
            let site = matches!(key, SourceKey::V6Site(_));
            let cap = if site {
                self.limits.max_per_site
            } else {
                self.limits.max_per_source
            };
            if state.by_key.get(key).copied().unwrap_or(0) >= cap {
                let tally = if site {
                    &mut state.refused.over_site
                } else {
                    &mut state.refused.over_source
                };
                *tally = tally.saturating_add(1);
                return None;
            }
        }
        state.connections += 1;
        for key in keys.iter().flatten() {
            *state.by_key.entry(*key).or_insert(0) += 1;
        }
        Some(ConnectionTicket {
            table: Arc::clone(self),
            keys,
        })
    }
}

pub fn spawn_refusal_report(table: &Arc<ConnectionTable>) {
    let every = table.limits.report_every.max(Duration::from_millis(1));
    let table = Arc::downgrade(table);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tick.tick().await;
        loop {
            tick.tick().await;
            let Some(table) = table.upgrade() else {
                return;
            };
            let refused = table.take_refusals();
            if refused.any() {
                warn!(
                    over_source = refused.over_source,
                    over_site = refused.over_site,
                    over_total = refused.over_total,
                    window_secs = every.as_secs(),
                    "connections were refused because a source, a site or the relay was over its \
                     connection cap; raise --max-connections-per-source, \
                     --max-connections-per-site or --max-connections if the traffic is genuine"
                );
            }
        }
    });
}

impl Drop for HandshakeTicket {
    fn drop(&mut self) {
        let mut state = self.table.lock();
        state.handshakes = state.handshakes.saturating_sub(1);
        if let Some(key) = &self.key {
            release(&mut state.handshakes_by_key, key);
        }
    }
}

impl Drop for ConnectionTicket {
    fn drop(&mut self) {
        let mut state = self.table.lock();
        state.connections = state.connections.saturating_sub(1);
        for key in self.keys.iter().flatten() {
            release(&mut state.by_key, key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn limits(total: usize, per_source: usize, per_site: usize) -> ServeLimits {
        ServeLimits {
            max_connections: total,
            max_per_source: per_source,
            max_per_site: per_site,
            ..ServeLimits::default()
        }
    }

    #[test]
    fn one_source_is_held_to_its_share_and_others_still_get_in() {
        let table = ConnectionTable::new(limits(100, 2, 8));
        let a = ip("203.0.113.9");
        let held: Vec<_> = (0..2)
            .map(|_| table.admit(a).expect("under the cap"))
            .collect();
        assert!(table.admit(a).is_none(), "a third connection from one IP");
        assert!(table.admit(ip("198.51.100.4")).is_some());
        drop(held);
        assert_eq!(table.connections_from(a), 0, "tickets give their slot back");
        assert!(table.admit(a).is_some());
    }

    #[test]
    fn ipv6_is_counted_per_subnet_and_per_site() {
        let table = ConnectionTable::new(limits(100, 2, 3));
        let _a = table.admit(ip("2001:db8:1:2::1")).unwrap();
        let _b = table.admit(ip("2001:db8:1:2::2")).unwrap();
        assert!(
            table.admit(ip("2001:db8:1:2::3")).is_none(),
            "rotating the interface id inside a /64 buys nothing"
        );
        let _c = table.admit(ip("2001:db8:1:3::1")).unwrap();
        assert!(
            table.admit(ip("2001:db8:1:4::1")).is_none(),
            "nor does hopping between the /64s of one /48"
        );
        assert!(table.admit(ip("2001:db8:2:1::1")).is_some());
    }

    #[test]
    fn the_table_has_a_ceiling_and_handshakes_have_their_own() {
        let table = ConnectionTable::new(ServeLimits {
            max_handshakes: 1,
            ..limits(2, 10, 10)
        });
        let _x = table.admit(ip("203.0.113.1")).unwrap();
        let _y = table.admit(ip("203.0.113.2")).unwrap();
        assert!(table.admit(ip("203.0.113.3")).is_none());
        let first = table.begin_handshake(ip("203.0.113.4"), false).unwrap();
        assert!(table.begin_handshake(ip("203.0.113.5"), true).is_none());
        assert_eq!(table.pending_handshakes(), 1);
        drop(first);
        assert!(table.begin_handshake(ip("203.0.113.5"), true).is_some());
    }

    #[test]
    fn a_refused_connection_is_counted_under_the_cap_that_refused_it() {
        let table = ConnectionTable::new(limits(5, 1, 2));
        let _first = table.admit(ip("203.0.113.9")).unwrap();
        assert!(table.admit(ip("203.0.113.9")).is_none());
        assert!(table.admit(ip("203.0.113.9")).is_none());

        let _a = table.admit(ip("2001:db8:1:2::1")).unwrap();
        let _b = table.admit(ip("2001:db8:1:3::1")).unwrap();
        assert!(table.admit(ip("2001:db8:1:4::1")).is_none());

        let _c = table.admit(ip("198.51.100.5")).unwrap();
        let _d = table.admit(ip("198.51.100.6")).unwrap();
        assert!(table.admit(ip("198.51.100.4")).is_none());

        assert_eq!(
            table.take_refusals(),
            Refusals {
                over_total: 1,
                over_source: 2,
                over_site: 1,
            }
        );
        assert_eq!(
            table.take_refusals(),
            Refusals::default(),
            "a report empties the tally it reported"
        );
        assert!(!Refusals::default().any());
    }

    #[test]
    fn a_validated_source_cannot_hold_every_handshake_slot() {
        let table = ConnectionTable::new(ServeLimits {
            max_handshakes: 100,
            max_handshakes_per_source: 2,
            ..ServeLimits::default()
        });
        let a = ip("203.0.113.7");
        let held: Vec<_> = (0..2)
            .map(|_| table.begin_handshake(a, true).unwrap())
            .collect();
        assert!(
            table.begin_handshake(a, true).is_none(),
            "a proven address is held to its share of handshakes"
        );
        assert!(table.begin_handshake(ip("198.51.100.7"), true).is_some());
        assert!(
            table.begin_handshake(a, false).is_some(),
            "an unproven address may be spoofed, so it is never charged to that address"
        );
        drop(held);
        assert!(table.begin_handshake(a, true).is_some());
    }
}
