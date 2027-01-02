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
    order: VecDeque<u16>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Lease {
    wire: u16,
    expires: Instant,
}

impl Queries {
    fn expire(&mut self, now: Instant) -> Option<u16> {
        if self.order.len() > 256 && self.bindings[self.order.back().unwrap()].expires <= now {
            *self = Self::default();
            return None;
        }
        let mut freed = None;
        while let Some(&id) = self.order.front() {
            if self.bindings[&id].expires > now {
                break;
            }
            self.order.pop_front();
            self.bindings.remove(&id);
            freed = Some(id);
        }
        if freed.is_some() && self.bindings.capacity() > 4 * self.bindings.len().max(64) {
            self.bindings.shrink_to_fit();
            self.order.shrink_to_fit();
        }
        freed
    }

    pub(super) fn reserve(&mut self, original: SocketAddr, body: &mut [u8]) -> Result<Lease> {
        let bytes = body.get_mut(..2).ok_or(WSAEINVAL)?;
        let id = u16::from_be_bytes([bytes[0], bytes[1]]);
        let now = Instant::now();
        let freed = self.expire(now);
        if self.bindings.len() > usize::from(u16::MAX) {
            return Err(WSAENOBUFS);
        }
        let mut wire = id;
        if self.bindings.contains_key(&id) {
            // A second resolver can use the same ID on the same socket.
            let start = RandomState::new().hash_one((original, id)) as u16;
            wire = std::iter::once(start)
                .chain(freed)
                .chain((1..=u16::MAX).map(|offset| start.wrapping_add(offset)))
                .find(|key| !self.bindings.contains_key(key))
                .ok_or(WSAENOBUFS)?;
            bytes.copy_from_slice(&wire.to_be_bytes());
        }
        let expires = now + LIFETIME;
        self.bindings.insert(
            wire,
            Binding {
                original,
                id,
                expires,
            },
        );
        self.order.push_back(wire);
        Ok(Lease { wire, expires })
    }

    pub(super) fn cancel(&mut self, lease: Lease) {
        if self
            .bindings
            .get(&lease.wire)
            .is_some_and(|b| b.expires == lease.expires)
        {
            self.bindings.remove(&lease.wire);
            if let Some(pos) = self.order.iter().rposition(|id| *id == lease.wire) {
                self.order.remove(pos);
            }
        }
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
fn saturated_table_reclaims_expired_ids_immediately() {
    let mut queries = Queries::default();
    let addr = "192.0.2.1:53".parse().unwrap();
    for id in 0..=u16::MAX {
        queries.reserve(addr, &mut id.to_be_bytes()).unwrap();
    }
    assert_eq!(queries.reserve(addr, &mut [1, 2]), Err(WSAENOBUFS));
    queries.bindings.get_mut(&0).unwrap().expires = Instant::now();
    let mut body = [1, 2];
    queries.reserve(addr, &mut body).unwrap();
    assert_eq!(body, [0, 0]);
    assert_eq!(queries.restore(&mut body), Some(addr));
    assert_eq!(body, [1, 2]);
    queries.expire(Instant::now() + LIFETIME);
    assert!(queries.bindings.is_empty() && queries.order.is_empty());
    assert_eq!(queries.bindings.capacity(), 0);
    assert_eq!(queries.order.capacity(), 0);
}

#[test]
fn rejected_expired_and_cancelled_queries() {
    let mut queries = Queries::default();
    let addr = "192.0.2.1:53".parse().unwrap();
    assert_eq!(queries.reserve(addr, &mut [1]), Err(WSAEINVAL));
    assert_eq!(queries.restore(&mut [0]), None);
    let mut old = queries.reserve(addr, &mut [0, 1]).unwrap();
    old.expires = Instant::now();
    queries.bindings.get_mut(&old.wire).unwrap().expires = old.expires;
    assert_eq!(queries.restore(&mut [0, 1]), None);
    let new = queries.reserve(addr, &mut [0, 1]).unwrap();
    assert_eq!(old.wire, new.wire);
    queries.cancel(old);
    assert_eq!(queries.restore(&mut [0, 1]), Some(addr));
    queries.cancel(new);
    assert_eq!(queries.restore(&mut [0, 1]), None);
}
