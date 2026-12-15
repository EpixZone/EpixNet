//! ECX sparse post-quantum ratchet. See the Signal Double Ratchet spec,
//! sections 5–6. Publish a new receive window immediately, but send with
//! it only after Braid advertises the following epoch.

use crate::braid::Braid;
use crate::crypto::{kdf, kdf32, mac};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub(super) const MAX_SKIP: u32 = 64;
pub(super) const HEADER_LEN: usize = 1 + 8 + 4 + 4 + crate::pq::CT_LEN;
type Key = [u8; 32];

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct Chain {
    epoch: u64,
    n: u32,
    ck: Key,
    routing: Key,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(super) struct Message {
    epoch: u64,
    n: u32,
    pub tag: Key,
    pub hk: Key,
    pub mk: Key,
}

impl Chain {
    fn new(epoch: u64, secret: &[u8]) -> Self {
        Self {
            epoch,
            n: 0,
            ck: secret[..32].try_into().unwrap(),
            routing: secret[32..].try_into().unwrap(),
        }
    }

    fn take(&mut self) -> Option<Message> {
        let mut step = Zeroizing::new([0u8; 64]);
        kdf(
            "epix-channel/spqr/v1 Chain Step",
            &[],
            &self.ck,
            &mut step[..],
        );
        let key = Message {
            epoch: self.epoch,
            n: self.n,
            tag: mac(&self.routing, b"tag"),
            hk: mac(&self.routing, b"hdr"),
            mk: step[32..].try_into().unwrap(),
        };
        self.n = self.n.checked_add(1)?;
        self.ck.copy_from_slice(&step[..32]);
        self.routing = mac(&self.routing, b"chain");
        Some(key)
    }

    fn window(&self, out: &mut Vec<(u32, Key)>) {
        let mut routing = Zeroizing::new(self.routing);
        for n in self.n..self.n.saturating_add(MAX_SKIP) {
            out.push((n, mac(&routing, b"tag")));
            *routing = mac(&routing, b"chain");
        }
    }

    fn header_key(&self, n: u32, tag: &Key) -> Option<Key> {
        if n.checked_sub(self.n)? >= MAX_SKIP {
            return None;
        }
        let mut routing = Zeroizing::new(self.routing);
        for _ in self.n..n {
            *routing = mac(&routing, b"chain");
        }
        (mac(&routing, b"tag") == *tag).then(|| mac(&routing, b"hdr"))
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Triple {
    braid: Braid,
    initiator: bool,
    root: Key,
    tx: Chain,
    rx: Chain,
    next_tx: Option<Chain>,
    next_rx: Option<Chain>,
    previous_sent: u32,
    skipped: Vec<Message>,
}

impl Drop for Triple {
    fn drop(&mut self) {
        self.root.zeroize();
    }
}

fn epoch_keys(root: &[u8], input: &[u8], epoch: u64, initiator: bool) -> (Key, Chain, Chain) {
    // RK || A→B (message, routing) || B→A (message, routing).
    let mut out = Zeroizing::new([0u8; 160]);
    let info = if epoch == 0 {
        "epix-channel/spqr/v1 Chain Start"
    } else {
        "epix-channel/spqr/v1 Chain Add Epoch"
    };
    kdf(info, root, input, &mut out[..]);
    let rk = out[..32].try_into().unwrap();
    let a = Chain::new(epoch, &out[32..96]);
    let b = Chain::new(epoch, &out[96..]);
    if initiator {
        (rk, a, b)
    } else {
        (rk, b, a)
    }
}

/// KDF_HYBRID. Neither ratchet ever receives the combined key as input.
pub(super) fn hybrid(ec: &Key, pq: &Key) -> Zeroizing<Key> {
    Zeroizing::new(kdf32("epix-channel/triple-hybrid/v1", pq, ec))
}

impl Triple {
    pub fn new(sk: &Key, initiator: bool) -> (Key, Self) {
        let mut input = Zeroizing::new([0u8; 96]);
        kdf("epix-channel/triple-init/v1", &[], sk, &mut input[..]);
        let ec = input[..32].try_into().unwrap();
        let braid = Braid::new(input[32..64].try_into().unwrap(), !initiator);
        let (root, tx, rx) = epoch_keys(&[], &input[64..], 0, initiator);
        (
            ec,
            Self {
                braid,
                initiator,
                root,
                tx,
                rx,
                next_tx: None,
                next_rx: None,
                previous_sent: 0,
                skipped: Vec::new(),
            },
        )
    }

    /// Check the structural assumptions of the epoch and receive-window
    /// models on restore. This cannot detect a consistent database rollback.
    pub(super) fn consistent(&self, initiator: bool, pending_opener: bool) -> bool {
        let Some(issued) = self.braid.issued(!initiator) else {
            return false;
        };
        // Either this direction has used the latest output, or it has
        // exactly one unconsumed successor waiting at counter zero.
        let installed = |active: &Chain, staged: &Option<Chain>| match staged {
            Some(next) => {
                active.epoch.checked_add(1) == Some(issued) && next.epoch == issued && next.n == 0
            }
            None => active.epoch == issued,
        };
        let opener_due = initiator && self.tx.epoch == 0 && self.tx.n == 0;
        self.initiator == initiator
            && pending_opener == opener_due
            && installed(&self.tx, &self.next_tx)
            && installed(&self.rx, &self.next_rx)
            && self.skipped.len() <= MAX_SKIP as usize
            && self.skipped.iter().all(|key| {
                key.n < u32::MAX
                    && key.epoch >= self.rx.epoch.saturating_sub(1)
                    && (key.epoch, key.n) < (self.rx.epoch, self.rx.n)
            })
            && self
                .skipped
                .windows(2)
                .all(|w| (w[0].epoch, w[0].n) < (w[1].epoch, w[1].n))
    }

    pub fn opener(&mut self) -> Option<Message> {
        let chain = if self.initiator {
            &mut self.tx
        } else {
            &mut self.rx
        };
        if chain.epoch != 0 || chain.n != 0 {
            return None;
        }
        chain.take()
    }

    fn advance(&mut self, epoch: u64, input: Key) -> Option<()> {
        let input = Zeroizing::new(input);
        if self.next_rx.is_some()
            || self.next_tx.is_some()
            || self.rx.epoch.checked_add(1)? != epoch
            || self.tx.epoch.checked_add(1)? != epoch
        {
            return None;
        }
        let (root, tx, rx) = epoch_keys(&self.root, &input[..], epoch, self.initiator);
        self.root = root;
        self.next_tx = Some(tx);
        self.next_rx = Some(rx);
        Some(())
    }

    pub fn send(&mut self, header: &mut [u8]) -> Option<(Message, bool)> {
        let previous = self.braid.epoch();
        let frame = self.braid.send()?;
        debug_assert_eq!(previous, frame.epoch);
        let epoch = frame.epoch.checked_sub(1)?;
        if epoch != self.tx.epoch {
            self.previous_sent = self.tx.n;
            self.tx = self.next_tx.take()?;
            if epoch != self.tx.epoch {
                return None;
            }
        }
        let key = self.tx.take()?;
        header.fill(0);
        header[0] = frame.kind;
        header[1..9].copy_from_slice(&frame.epoch.to_be_bytes());
        header[9..13].copy_from_slice(&key.n.to_be_bytes());
        header[13..17].copy_from_slice(&self.previous_sent.to_be_bytes());
        header
            .get_mut(17..17 + frame.data.len())?
            .copy_from_slice(&frame.data);
        if let Some((epoch, secret)) = frame.output {
            self.advance(epoch, secret)?;
        }
        Some((key, frame.output.is_some()))
    }

    pub fn tags(&self) -> Vec<(u32, Key)> {
        let mut tags = Vec::with_capacity(self.skipped.len() + MAX_SKIP as usize);
        tags.extend(self.skipped.iter().map(|m| (m.n, m.tag)));
        self.rx.window(&mut tags);
        if let Some(chain) = &self.next_rx {
            chain.window(&mut tags);
        }
        tags
    }

    pub fn header_key(&self, n: u32, tag: &Key) -> Option<Zeroizing<Key>> {
        self.skipped
            .iter()
            .find(|m| m.n == n && m.tag == *tag)
            .map(|m| m.hk)
            .or_else(|| self.rx.header_key(n, tag))
            .or_else(|| self.next_rx.as_ref()?.header_key(n, tag))
            .map(Zeroizing::new)
    }

    fn skip_to(&mut self, until: u32) -> Option<()> {
        if until.checked_sub(self.rx.n)? > MAX_SKIP {
            return None;
        }
        while self.rx.n < until {
            self.skipped.push(self.rx.take()?);
        }
        let excess = self.skipped.len().saturating_sub(MAX_SKIP as usize);
        self.skipped.drain(..excess);
        Some(())
    }

    // Derive the payload key on a disposable state. Only feed the Braid
    // component to the incremental KEM after payload authentication.
    pub fn receive(&mut self, n: u32, tag: &Key, header: &[u8]) -> Option<Message> {
        let epoch = wire_epoch(header)?.checked_sub(1)?;
        if u32::from_be_bytes(header[9..13].try_into().ok()?) != n {
            return None;
        }
        if let Some(i) = self
            .skipped
            .iter()
            .position(|m| m.epoch == epoch && m.n == n && m.tag == *tag)
        {
            return Some(self.skipped.remove(i));
        }
        if self.rx.epoch != epoch {
            if self.next_rx.as_ref()?.epoch != epoch {
                return None;
            }
            self.skip_to(u32::from_be_bytes(header[13..17].try_into().ok()?))?;
            self.rx = self.next_rx.take()?;
            // Expire skipped keys after the following receive epoch, even
            // when one lost message would otherwise live forever.
            self.skipped.retain(|m| m.epoch >= epoch.saturating_sub(1));
        }
        self.skip_to(n)?;
        let key = self.rx.take()?;
        (key.tag == *tag).then_some(key)
    }

    pub fn authenticate_frame(&mut self, header: &[u8]) -> Option<()> {
        let epoch = wire_epoch(header)?;
        if let Some((index, secret)) = self.braid.receive(epoch, header[0], &header[17..])? {
            self.advance(index, secret)?;
        }
        Some(())
    }

    pub fn pending(&self) -> usize {
        self.skipped.len()
    }

    #[cfg(test)]
    pub fn epochs(&self) -> (u64, u64, u64) {
        (self.braid.epoch(), self.tx.epoch, self.rx.epoch)
    }
}

fn wire_epoch(header: &[u8]) -> Option<u64> {
    if header.len() != HEADER_LEN {
        return None;
    }
    Some(u64::from_be_bytes(header[1..9].try_into().ok()?))
}

#[test]
fn independent_schedule_vector() {
    // Frozen from a separate RFC 5869 expansion using Python hmac.digest.
    // Hash the checkpoints together so the byte order and all labels matter.
    use sha2::{Digest, Sha256};
    let (ec, mut a) = Triple::new(&std::array::from_fn(|i| i as u8), true);
    let mut checkpoints = Sha256::new();
    checkpoints.update(ec);
    checkpoints.update(a.root);
    let first = a.opener().unwrap();
    checkpoints.update(first.mk);
    checkpoints.update(*hybrid(&ec, &first.mk));
    a.advance(1, std::array::from_fn(|i| i as u8 + 32)).unwrap();
    checkpoints.update(a.root);
    checkpoints.update(a.next_tx.as_mut().unwrap().take().unwrap().tag);
    assert_eq!(
        hex::encode(checkpoints.finalize()),
        "5a4a24eb83b225c26fe43336acceaca92e830dc4cdba974251ac60fa41c9245e"
    );
}
