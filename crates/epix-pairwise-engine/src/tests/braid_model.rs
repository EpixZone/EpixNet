//! Bounded explicit-state check for the single-chunk ECX profile of Braid.
//!
//! Run standalone with `rustc --edition 2021 --test braid_model.rs -o /tmp/braid-model`
//! and `/tmp/braid-model --nocapture`. The crate tests also compare every
//! reachable local transition to the implementation with real KEM messages.
//!
//! Bounds and assumptions:
//! * Two honest endpoints, one session, four epochs (two of each role).
//!   Each party keeps its latest committed state. No rollback or local fork.
//! * Ideal authenticated frames. Per epoch there is just one possible valid
//!   value per component. Either endpoint can send at any time. Any frame
//!   ever sent can be withheld forever, reordered or delivered repeatedly.
//!   One bit per frame class suffices because retransmissions are identical.
//! * Recovery assumes both parties resume sending and fresh frames get
//!   through. No progress guarantee is possible under permanent suppression.
//!
//! This checks stage ordering, epoch agreement and recovery in that finite
//! model. It does not prove secrecy, KEM security, primitive correctness,
//! unbounded progress or retention of skipped keys by an outer ratchet.

use std::collections::{HashSet, VecDeque};

pub(crate) const EPOCHS: u8 = 4;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum Stage {
    Ready,
    HeaderSent,
    HaveFirst,
    VectorSent,
    Waiting,
    HaveHeader,
    FirstSent,
    HaveVector,
    LastSent,
}

use Stage::*;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct Local(pub(crate) u8, pub(crate) Stage);

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum Part {
    Empty,
    Header,
    First,
    Vector,
    Last,
}

use Part::*;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct Wire(pub(crate) u8, pub(crate) Part);

impl Wire {
    fn bit(self) -> u32 {
        1 << (5 * (self.0 - 1) + self.1 as u8)
    }

    fn sender(self) -> usize {
        // The owner of the public key alternates every epoch.
        let owner = (self.0 as usize - 1) % 2;
        if matches!(self.1, Header | Vector) {
            owner
        } else {
            1 - owner
        }
    }
}

impl Local {
    pub(crate) fn produced(self) -> u8 {
        match self.1 {
            FirstSent | HaveVector | LastSent => self.0,
            _ => self.0 - 1,
        }
    }

    fn rank(self) -> u8 {
        self.0 * 5
            + match self.1 {
                Ready | Waiting => 0,
                HeaderSent | HaveHeader => 1,
                HaveFirst | FirstSent => 2,
                VectorSent | HaveVector => 3,
                LastSent => 4,
            }
    }

    pub(crate) fn send(self) -> (Wire, Self) {
        let (part, next) = match self.1 {
            Ready | HeaderSent => (Header, HeaderSent),
            HaveFirst | VectorSent => (Vector, VectorSent),
            Waiting => (Empty, Waiting),
            HaveHeader | FirstSent => (First, FirstSent),
            HaveVector | LastSent => (Last, LastSent),
        };
        (Wire(self.0, part), Self(self.0, next))
    }

    fn receive(self, wire: Wire) -> Self {
        let e = self.0;
        // Project a valid delivery onto the ordered milestones of one
        // exchange. An event already passed has no effect on that party.
        match (self.1, wire.0, wire.1) {
            (Waiting, n, Header) if n == e => Self(e, HaveHeader),
            (HeaderSent, n, First) if n == e => Self(e, HaveFirst),
            (FirstSent, n, Vector) if n == e => Self(e, HaveVector),
            (VectorSent, n, Last) if n == e => Self(e + 1, Waiting),
            (LastSent, n, Empty) if n == e + 1 => Self(e + 1, Ready),
            _ => self,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Network {
    peers: [Local; 2],
    sent: u32,
}

impl Network {
    fn finished(self) -> bool {
        self.peers.iter().all(|p| p.0 > EPOCHS)
    }

    fn send(mut self, from: usize) -> (Self, Wire) {
        let (wire, after) = self.peers[from].send();
        assert_eq!(wire.sender(), from);
        // Even the first Ct1, which emits a new key to its creator, must
        // travel under a key already available to the other endpoint.
        assert!(wire.0 - 1 <= self.peers[1 - from].produced());
        self.sent |= wire.bit();
        self.peers[from] = after;
        (self, wire)
    }

    fn deliver(mut self, wire: Wire) -> Self {
        assert_ne!(self.sent & wire.bit(), 0);
        let to = 1 - wire.sender();
        let before = self.peers[to];
        assert!(wire.0 - 1 <= before.produced());
        let after = before.receive(wire);
        if wire.0 < before.0 {
            assert_eq!(before, after);
        }
        assert_eq!(after.receive(wire), after);
        self.peers[to] = after;
        self
    }

    fn check_step(self, next: Self) {
        let [a, b] = next.peers;
        assert!(a.0.abs_diff(b.0) <= 1);
        assert!(a.produced().abs_diff(b.produced()) <= 1);
        for (before, after) in self.peers.into_iter().zip(next.peers) {
            assert!(
                after.produced() == before.produced() || after.produced() == before.produced() + 1
            );
            assert!(after == before || after.rank() > before.rank());
        }
    }

    fn check_recovery(self) {
        // Check *both* orderings of the next two fresh deliveries. Every
        // such pair must advance a bounded monotone rank or finish. Since
        // every reachable successor is checked too, no sequence of those
        // pairs can loop below the bound. Replays never lower the rank.
        for order in [[0, 1], [1, 0]] {
            let mut n = self;
            for sender in order {
                if n.finished() {
                    break;
                }
                let (sent, wire) = n.send(sender);
                n = sent.deliver(wire);
            }
            assert!(n.finished() || self.peers != n.peers, "stuck at {self:?}");
        }
    }
}

pub(crate) fn explore() -> (usize, HashSet<(Local, Wire, Local)>) {
    let start = Network {
        peers: [Local(1, Ready), Local(1, Waiting)],
        sent: 0,
    };
    let mut queue = VecDeque::from([start]);
    let mut seen = HashSet::from([start]);
    let mut receives = HashSet::new();
    let mut finished = 0;
    while let Some(n) = queue.pop_front() {
        if n.finished() {
            assert!(n.peers.iter().all(|p| p.produced() == EPOCHS));
            finished += 1;
            continue;
        }
        n.check_recovery();
        let mut visit = |next| {
            n.check_step(next);
            if seen.insert(next) {
                queue.push_back(next);
            }
        };
        for side in [0, 1] {
            visit(n.send(side).0);
        }
        for epoch in 1..=EPOCHS + 1 {
            for kind in [Empty, Header, First, Vector, Last] {
                let wire = Wire(epoch, kind);
                if n.sent & wire.bit() != 0 {
                    let to = 1 - wire.sender();
                    let next = n.deliver(wire);
                    receives.insert((n.peers[to], wire, next.peers[to]));
                    visit(next);
                }
            }
        }
    }
    assert!(finished > 0);
    (seen.len(), receives)
}

#[test]
fn every_reachable_prefix_can_recover_with_bidirectional_delivery() {
    let (states, receives) = explore();
    println!(
        "{EPOCHS} epochs, {states} reachable network states, {} distinct local receive transitions",
        receives.len()
    );
}
