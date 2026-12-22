// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
// Copyright (C) 2026 0x9Angel.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use snow::params::{CipherChoice, DHChoice, HashChoice};
use snow::resolvers::{CryptoResolver, DefaultResolver};
use snow::types::{Cipher, Dh, Hash, Random};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

type Held = Option<Zeroizing<[u8; 32]>>;

#[derive(Clone)]
pub struct StaticKey(Arc<Mutex<Held>>);

impl StaticKey {
    #[must_use]
    pub fn new(sk: &[u8; 32]) -> Self {
        let key = Self(Arc::new(Mutex::new(Some(Zeroizing::new([0u8; 32])))));
        if let Some(held) = key.held().as_mut() {
            held.copy_from_slice(sk);
        }
        key
    }

    fn held(&self) -> MutexGuard<'_, Held> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[must_use]
    pub fn get(&self) -> Option<Zeroizing<[u8; 32]>> {
        let held = self.held();
        let sk = held.as_ref()?;
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&sk[..]);
        Some(out)
    }

    pub fn wipe(&self) {
        *self.held() = None;
    }

    #[must_use]
    pub fn is_wiped(&self) -> bool {
        self.held().is_none()
    }
}

pub(crate) struct ZeroizingResolver;

impl CryptoResolver for ZeroizingResolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        DefaultResolver.resolve_rng()
    }

    fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
        match choice {
            DHChoice::Curve25519 => Some(Box::new(ZeroizingDh25519::default())),
            DHChoice::Ed448 => None,
        }
    }

    fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn Hash>> {
        DefaultResolver.resolve_hash(choice)
    }

    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        DefaultResolver.resolve_cipher(choice)
    }
}

struct ZeroizingDh25519 {
    secret: StaticSecret,
    public: [u8; 32],
}

impl Default for ZeroizingDh25519 {
    fn default() -> Self {
        Self {
            secret: StaticSecret::from([0u8; 32]),
            public: [0u8; 32],
        }
    }
}

impl ZeroizingDh25519 {
    fn hold(&mut self, bytes: &Zeroizing<[u8; 32]>) {
        self.secret = StaticSecret::from(**bytes);
        self.public = PublicKey::from(&self.secret).to_bytes();
    }
}

impl Dh for ZeroizingDh25519 {
    fn name(&self) -> &'static str {
        "25519"
    }

    fn pub_len(&self) -> usize {
        32
    }

    fn priv_len(&self) -> usize {
        32
    }

    fn set(&mut self, privkey: &[u8]) {
        let mut bytes = Zeroizing::new([0u8; 32]);
        let n = privkey.len().min(32);
        bytes[..n].copy_from_slice(&privkey[..n]);
        self.hold(&bytes);
    }

    fn generate(&mut self, rng: &mut dyn Random) {
        let mut bytes = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut bytes[..]);
        self.hold(&bytes);
    }

    fn pubkey(&self) -> &[u8] {
        &self.public
    }

    fn privkey(&self) -> &[u8] {
        self.secret.as_bytes()
    }

    fn dh(&self, pubkey: &[u8], out: &mut [u8]) -> Result<(), snow::Error> {
        let (Some(theirs), Some(out)) = (pubkey.get(..32), out.get_mut(..32)) else {
            return Err(snow::Error::Dh);
        };
        let mut point = [0u8; 32];
        point.copy_from_slice(theirs);
        let shared = self.secret.diffie_hellman(&PublicKey::from(point));
        out.copy_from_slice(shared.as_bytes());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handshake(initiator: snow::Builder<'_>, responder: snow::Builder<'_>) -> [u8; 32] {
        let mut initiator = initiator.build_initiator().unwrap();
        let mut responder = responder.build_responder().unwrap();
        let mut wire = [0u8; 1024];
        let mut read = [0u8; 1024];
        let mut turn = 0;
        while !(initiator.is_handshake_finished() && responder.is_handshake_finished()) {
            let (from, to) = if turn % 2 == 0 {
                (&mut initiator, &mut responder)
            } else {
                (&mut responder, &mut initiator)
            };
            let n = from.write_message(&[], &mut wire).unwrap();
            to.read_message(&wire[..n], &mut read).unwrap();
            turn += 1;
        }
        let mut hash = [0u8; 32];
        hash.copy_from_slice(initiator.get_handshake_hash());
        assert_eq!(hash, responder.get_handshake_hash());
        hash
    }

    fn keypair(seed: u8) -> ([u8; 32], [u8; 32]) {
        let sk = [seed; 32];
        (sk, PublicKey::from(&StaticSecret::from(sk)).to_bytes())
    }

    fn builder(pattern: &str, zeroizing: bool) -> snow::Builder<'static> {
        let params = pattern.parse().unwrap();
        if zeroizing {
            snow::Builder::with_resolver(params, Box::new(ZeroizingResolver))
        } else {
            snow::Builder::new(params)
        }
    }

    #[test]
    fn the_zeroizing_dh_speaks_with_snow_defaults_both_ways() {
        let (server_sk, server_pk) = keypair(7);
        let (client_sk, client_pk) = keypair(9);
        for pattern in [
            "Noise_XK_25519_ChaChaPoly_BLAKE2s",
            "Noise_IK_25519_ChaChaPoly_BLAKE2s",
        ] {
            for (initiator_zeroizes, responder_zeroizes) in
                [(true, false), (false, true), (true, true)]
            {
                handshake(
                    builder(pattern, initiator_zeroizes)
                        .local_private_key(&client_sk)
                        .remote_public_key(&server_pk),
                    builder(pattern, responder_zeroizes).local_private_key(&server_sk),
                );
            }
        }
        let mut dh = ZeroizingDh25519::default();
        dh.set(&client_sk);
        assert_eq!(dh.pubkey(), client_pk);
        assert_eq!(dh.privkey(), client_sk);
    }

    #[test]
    fn a_wiped_static_key_hands_out_nothing_to_any_holder() {
        let key = StaticKey::new(&[5u8; 32]);
        let holder = key.clone();
        assert_eq!(holder.get().as_deref(), Some(&[5u8; 32]));
        key.wipe();
        assert!(holder.get().is_none());
        assert!(holder.is_wiped());
    }

    #[test]
    fn a_dh_refuses_a_short_point_instead_of_panicking() {
        let mut dh = ZeroizingDh25519::default();
        dh.set(&[3u8; 32]);
        let mut out = [0u8; 32];
        assert!(dh.dh(&[1u8; 16], &mut out).is_err());
        assert!(dh.dh(&[1u8; 32], &mut [0u8; 8]).is_err());
    }
}
