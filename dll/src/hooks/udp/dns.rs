// Copyright (C) 2026 Dmitry Esin
// SPDX-License-Identifier: GPL-3.0-only
// This software is provided without warranty. See LICENSE for details.

//! Per-association DNS transaction IDs. Keep bindings briefly after delivery
//! so duplicate and reordered replies cannot acquire another resolver's address.

use super::*;
use std::hash::{BuildHasher, RandomState};

const LIFETIME: Duration = Duration::from_secs(60);

struct Binding {
    original: SocketAddr,
    id: u16,
    expires: Instant,
}

#[derive(Default)]
pub(super) struct Queries {
    bindings: HashMap<u16, Binding>,
    sweep: Option<Instant>,
}

impl Queries {
    pub(super) fn reserve(&mut self, original: SocketAddr, body: &mut [u8]) -> Result<u16> {
        let bytes = body.get_mut(..2).ok_or(WSAEINVAL)?;
        let id = u16::from_be_bytes([bytes[0], bytes[1]]);
        let now = Instant::now();
        if self.sweep.is_none_or(|next| next <= now) {
            self.bindings.retain(|_, entry| entry.expires > now);
            self.sweep = Some(now + Duration::from_secs(1));
        }
        if self.bindings.len() > usize::from(u16::MAX) {
            return Err(WSAENOBUFS);
        }
        let mut wire = id;
        if self.bindings.contains_key(&id) {
            // A second resolver can use the same ID on the same socket.
            let start = RandomState::new().hash_one((original, id)) as u16;
            wire = (0..=u16::MAX)
                .map(|offset| start.wrapping_add(offset))
                .find(|key| !self.bindings.contains_key(key))
                .ok_or(WSAENOBUFS)?;
            bytes.copy_from_slice(&wire.to_be_bytes());
        }
        self.bindings.insert(
            wire,
            Binding {
                original,
                id,
                expires: now + LIFETIME,
            },
        );
        Ok(wire)
    }

    pub(super) fn cancel(&mut self, wire: u16) {
        self.bindings.remove(&wire);
    }

    pub(super) fn restore(&self, body: &mut [u8]) -> Option<SocketAddr> {
        let bytes = body.get_mut(..2)?;
        let wire = u16::from_be_bytes([bytes[0], bytes[1]]);
        let binding = self.bindings.get(&wire)?;
        if binding.expires <= Instant::now() {
            return None;
        }
        bytes.copy_from_slice(&binding.id.to_be_bytes());
        Some(binding.original)
    }
}

#[test]
fn rejected_expired_and_cancelled_queries() {
    let mut queries = Queries::default();
    let addr = "192.0.2.1:53".parse().unwrap();
    assert_eq!(queries.reserve(addr, &mut [1]), Err(WSAEINVAL));
    assert_eq!(queries.restore(&mut [0]), None);
    let wire = queries.reserve(addr, &mut [0, 1]).unwrap();
    queries.bindings.get_mut(&wire).unwrap().expires = Instant::now();
    assert_eq!(queries.restore(&mut [0, 1]), None);
    queries.sweep = None;
    assert_eq!(queries.reserve(addr, &mut [0, 1]), Ok(wire));
    queries.cancel(wire);
    assert_eq!(queries.restore(&mut [0, 1]), None);
}
