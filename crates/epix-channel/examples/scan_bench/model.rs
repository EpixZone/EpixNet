//! A MODEL of the v0.7 first-contact probe, for timing only.
//!
//! The v0.7 handshake, record layout and scanner are not built yet. This
//! module does the receiver's work for one record exactly as the design
//! states it (sections 14.3, 14.4 and 14.7 of the per-xite pools design, which
//! is not in this repository yet; `docs/scan-benchmark.md` restates the
//! steps), with the
//! real primitives, so the cost of a scan can be measured before that code
//! exists. It is not the implementation and must not become one: it has no
//! sessions, no store and no replay rule, and the real scanner replaces it.
//!
//! Per slot, for a record that matched no session tag:
//!
//! ```text
//! eph    = Elligator2.decode(tag)
//! DH2    = X25519(IK_B, eph)
//! mk     = HKDF(salt=tag, ikm=DH2, info="epix-channel/fc-mask/v2", 32)
//! mask   = ChaCha20 keystream under mk, zero nonce, from block 0, 1658 bytes
//! c      = Kemeleon.decode(W XOR mask)
//! per held generation that covers the record's week:
//!   DH3    = X25519(SPK_B, eph)
//!   ss     = ML-KEM.Decaps(pqk_B, c)
//!   th1    = SHA-256(ctx | tag | W)                       1722 bytes
//!   fc_key = HKDF(salt=th1, ikm=DH2 | DH3 | ss, info="epix-channel/fc-hdr/v2", 32)
//!   open the 96-byte header block with fc_key, associated data th1
//! ```
//!
//! The design does not state the header nonce. The model derives it from the
//! tag once per slot, as today's code does. `fc_key` is used for one header
//! only, so any fixed nonce is sound, and the cost is the same either way.

use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use epix_pairwise_engine::crypto::{aead_open, kdf, kdf32};
use epix_pairwise_engine::{curve, kemeleon, pq};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::Path;
use std::time::{Duration, Instant};

pub const SLOTS: usize = 8;
pub const TAG_LEN: usize = 32;
/// One slot of a v0.7 record (spec 14.4).
pub const SLOT_LEN: usize = 1888;
/// The sealed first-contact header: 80 bytes (`IK_A` 32, ratchet key 32,
/// `hs_ms` 8, `it_A` 8) plus the 16-byte AEAD tag.
pub const FC_HDR_PLAIN: usize = 80;
pub const FC_HDR_BLOCK: usize = FC_HDR_PLAIN + 16;
/// Tags and slots: the part of a record that does not depend on its bucket.
pub const FIXED_LEN: usize = SLOTS * TAG_LEN + SLOTS * SLOT_LEN;

const MASK_INFO: &str = "epix-channel/fc-mask/v2";
const HDR_INFO: &str = "epix-channel/fc-hdr/v2";
const NONCE_INFO: &str = "epix-channel/fc-hdr-nonce/v2";

/// How often each primitive ran. The gate in spec 14.7 is stated in these.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Counters {
    pub elligator: u64,
    pub x25519: u64,
    pub mask: u64,
    pub kemeleon: u64,
    pub decaps: u64,
    pub hash: u64,
    pub header_attempts: u64,
}

/// Time spent in each primitive, summed over the scan.
#[derive(Debug, Default, Clone, Copy)]
pub struct Timers {
    pub elligator: Duration,
    pub x25519: Duration,
    pub mask: Duration,
    pub kemeleon: Duration,
    pub decaps: Duration,
    pub hash: Duration,
    pub header_attempts: Duration,
}

/// One prekey generation as the receiver holds it.
struct Generation {
    spk_priv: [u8; 32],
    /// The same key, kept ready for the exchanges of a scan.
    spk: curve::DhSecret,
    pq: pq::PqSecret,
    /// `SHA-256("epix-channel/ctx/v2" | C | SHA-256(bundle_auth_payload_B))`.
    /// It names the channel and this generation's signed bundle, so it is
    /// fixed per generation and computed once.
    ctx: [u8; 32],
}

/// The public half of a generation: what a sender reads from the bundle.
#[cfg_attr(not(test), allow(dead_code))]
pub struct PublicGeneration {
    pub ik: [u8; 32],
    pub spk: [u8; 32],
    pub pqk: [u8; pq::PK_LEN],
    pub ctx: [u8; 32],
}

/// What probing one record found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probe {
    /// No slot opened with any held generation.
    NotMine,
    /// Slot `slot` is a first contact for this identity, opened with
    /// generation `generation`; `header` is the 80-byte plaintext.
    Opened {
        slot: usize,
        generation: usize,
        header: Vec<u8>,
    },
    /// The bytes are too short to be a v0.7 record.
    Malformed,
}

pub struct Scanner {
    ik_priv: [u8; 32],
    /// The same key, kept ready for the exchanges of a scan.
    ik: curve::DhSecret,
    generations: Vec<Generation>,
    pub counters: Counters,
    pub timers: Timers,
}

/// The X25519 implementation the model's receiver runs.
pub fn x25519_backend() -> &'static str {
    curve::DhSecret::backend()
}

/// The ML-KEM implementation the model's receiver runs.
pub fn ml_kem_backend() -> &'static str {
    pq::backend_name()
}

fn derive(seed: &[u8; 32], label: &str, index: u32, out: &mut [u8]) {
    kdf(label, &index.to_le_bytes(), seed, out);
}

fn timed<T>(count: &mut u64, spent: &mut Duration, f: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let out = f();
    *spent += start.elapsed();
    *count += 1;
    out
}

fn th1(ctx: &[u8; 32], tag: &[u8; 32], cell: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ctx);
    hasher.update(tag);
    hasher.update(cell);
    hasher.finalize().into()
}

/// The ChaCha20 keystream (RFC 8439) under `key` with a nonce of 12 zero
/// bytes, from block 0. A mask key is used for one cell only, so the fixed
/// nonce is sound.
fn mask_stream(key: &[u8; 32]) -> [u8; kemeleon::CELL_LEN] {
    let mut out = [0u8; kemeleon::CELL_LEN];
    ChaCha20::new(&(*key).into(), &[0u8; 12].into()).apply_keystream(&mut out);
    out
}

fn mask_cell(tag: &[u8; 32], dh2: &[u8; 32], cell: &[u8]) -> [u8; kemeleon::CELL_LEN] {
    let mut out = mask_stream(&kdf32(MASK_INFO, tag, dh2));
    for (o, c) in out.iter_mut().zip(cell) {
        *o ^= c;
    }
    out
}

fn header_nonce(tag: &[u8; 32]) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    kdf(NONCE_INFO, &[], tag, &mut nonce);
    nonce
}

fn header_key(th1: &[u8; 32], dh2: &[u8; 32], dh3: &[u8; 32], ss: &[u8; 32]) -> [u8; 32] {
    let mut ikm = [0u8; 96];
    ikm[..32].copy_from_slice(dh2);
    ikm[32..64].copy_from_slice(dh3);
    ikm[64..].copy_from_slice(ss);
    kdf32(HDR_INFO, th1, &ikm)
}

impl Scanner {
    /// A receiver with one identity key and `generations` prekey generations,
    /// all derived from `seed` so a run can be repeated.
    pub fn new(seed: &[u8; 32], generations: usize) -> Self {
        let mut ik_priv = [0u8; 32];
        derive(seed, "scan-bench/ik", 0, &mut ik_priv);
        let generations = (0..generations as u32)
            .map(|g| {
                let mut spk_priv = [0u8; 32];
                derive(seed, "scan-bench/spk", g, &mut spk_priv);
                let mut pq_seed = [0u8; pq::SEED_LEN];
                derive(seed, "scan-bench/pq", g, &mut pq_seed);
                let mut ctx = [0u8; 32];
                derive(seed, "scan-bench/ctx", g, &mut ctx);
                Generation {
                    spk: curve::DhSecret::new(&spk_priv),
                    spk_priv,
                    pq: pq::PqSecret::from_seed(&pq_seed),
                    ctx,
                }
            })
            .collect();
        Self {
            ik: curve::DhSecret::new(&ik_priv),
            ik_priv,
            generations,
            counters: Counters::default(),
            timers: Timers::default(),
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn public(&self, generation: usize) -> PublicGeneration {
        let g = &self.generations[generation];
        PublicGeneration {
            ik: curve::public_key(&self.ik_priv),
            spk: curve::public_key(&g.spk_priv),
            pqk: g.pq.public(),
            ctx: g.ctx,
        }
    }

    /// Probe every slot of one record with every held generation.
    pub fn probe_record(&mut self, ct: &[u8]) -> Probe {
        if ct.len() < FIXED_LEN {
            return Probe::Malformed;
        }
        for slot in 0..SLOTS {
            let tag: [u8; 32] = ct[slot * TAG_LEN..(slot + 1) * TAG_LEN]
                .try_into()
                .expect("32 bytes");
            let start = SLOTS * TAG_LEN + slot * SLOT_LEN;
            let body = &ct[start..start + SLOT_LEN];
            if let Some((generation, header)) = self.probe_slot(&tag, body) {
                return Probe::Opened {
                    slot,
                    generation,
                    header,
                };
            }
        }
        Probe::NotMine
    }

    fn probe_slot(&mut self, tag: &[u8; 32], slot: &[u8]) -> Option<(usize, Vec<u8>)> {
        let (c, t) = (&mut self.counters, &mut self.timers);
        let cell = &slot[..kemeleon::CELL_LEN];
        let header = &slot[kemeleon::CELL_LEN..kemeleon::CELL_LEN + FC_HDR_BLOCK];
        // Every 32-byte string decodes to some key (spec 14.3), so this gives
        // no early exit. A `None` would be a bug in the curve library.
        let eph = timed(&mut c.elligator, &mut t.elligator, || {
            curve::elligator_decode(tag)
        })?;
        let dh2 = timed(&mut c.x25519, &mut t.x25519, || self.ik.dh(&eph));
        let unmasked = timed(&mut c.mask, &mut t.mask, || mask_cell(tag, &dh2, cell));
        let ciphertext = timed(&mut c.kemeleon, &mut t.kemeleon, || {
            kemeleon::decode(&unmasked)
        });
        let nonce = header_nonce(tag);
        for (index, g) in self.generations.iter().enumerate() {
            let dh3 = timed(&mut c.x25519, &mut t.x25519, || g.spk.dh(&eph));
            let ss = timed(&mut c.decaps, &mut t.decaps, || g.pq.decaps(&ciphertext));
            let th1 = timed(&mut c.hash, &mut t.hash, || th1(&g.ctx, tag, cell));
            let opened = timed(&mut c.header_attempts, &mut t.header_attempts, || {
                let key = header_key(&th1, &dh2, &dh3, &ss);
                aead_open(&key, &nonce, &th1, header)
            });
            if let Some(plain) = opened {
                return Some((index, plain));
            }
        }
        None
    }
}

/// The "no first contact for me" marks of spec 14.7: one 16-byte record id
/// per record that was probed with every held generation and did not open.
/// A marked record is never probed again.
#[derive(Default)]
pub struct Marks(HashSet<[u8; 16]>);

impl Marks {
    pub fn contains(&self, id: &[u8; 16]) -> bool {
        self.0.contains(id)
    }

    pub fn insert(&mut self, id: [u8; 16]) {
        self.0.insert(id);
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Marks stored as a flat file of 16-byte ids. A missing file is no marks.
    pub fn load(path: &Path) -> Result<Self, String> {
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        if bytes.len() % 16 != 0 {
            return Err(format!(
                "{}: {} bytes is not a whole number of 16-byte ids",
                path.display(),
                bytes.len()
            ));
        }
        Ok(Self(
            bytes
                .chunks_exact(16)
                .map(|id| id.try_into().expect("16 bytes"))
                .collect(),
        ))
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let mut ids: Vec<&[u8; 16]> = self.0.iter().collect();
        ids.sort();
        let bytes: Vec<u8> = ids.into_iter().flatten().copied().collect();
        std::fs::write(path, bytes).map_err(|e| format!("{}: {e}", path.display()))
    }
}

/// The sender's side of a first contact, for the positive control only: the
/// model must open a slot that really is addressed to it, or its timing of a
/// miss proves nothing.
#[cfg(test)]
pub fn seal_first_contact(
    to: &PublicGeneration,
    header_plain: &[u8; FC_HDR_PLAIN],
    rng: u64,
) -> ([u8; 32], [u8; SLOT_LEN]) {
    use epix_pairwise_engine::crypto::aead_seal;
    let mut counter = 0u64;
    let mut draw = |out: &mut [u8]| {
        super::pool::fill(rng, counter, out);
        counter += 1;
    };
    // An ephemeral key that has an Elligator2 representative (about half do).
    let (e, tag) = loop {
        let mut e = [0u8; 32];
        draw(&mut e);
        let mut tweak = [0u8; 1];
        draw(&mut tweak);
        if let Some(tag) = curve::elligator_encode(&e, tweak[0]) {
            break (e, tag);
        }
    };
    let dh2 = curve::dh(&e, &to.ik);
    let dh3 = curve::dh(&e, &to.spk);
    // Encapsulate until the ciphertext has a Kemeleon encoding (57% do).
    let (cell, ss) = loop {
        let mut m = [0u8; 32];
        draw(&mut m);
        let mut encoder_seed = [0u8; 32];
        draw(&mut encoder_seed);
        let (ciphertext, ss) = pq::encaps(&to.pqk, &m).expect("the generation's key is valid");
        if let Some(cell) = kemeleon::encode(&ciphertext, &encoder_seed) {
            break (cell, ss);
        }
    };
    // XOR is its own inverse: masking is the same call as unmasking.
    let masked = mask_cell(&tag, &dh2, &cell);
    let th1 = th1(&to.ctx, &tag, &masked);
    let key = header_key(&th1, &dh2, &dh3, &ss);
    let header = aead_seal(&key, &header_nonce(&tag), &th1, header_plain);
    let mut slot = [0u8; SLOT_LEN];
    draw(&mut slot);
    slot[..kemeleon::CELL_LEN].copy_from_slice(&masked);
    slot[kemeleon::CELL_LEN..kemeleon::CELL_LEN + FC_HDR_BLOCK].copy_from_slice(&header);
    (tag, slot)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pool;
    use chacha20poly1305::aead::{Aead, KeyInit};
    use chacha20poly1305::ChaCha20Poly1305;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn random_record(seed: u64) -> Vec<u8> {
        let mut ct = vec![0u8; pool::NEXT_BUCKET];
        pool::fill(seed, 0, &mut ct);
        ct
    }

    fn place(ct: &mut [u8], slot: usize, tag: &[u8; 32], body: &[u8; SLOT_LEN]) {
        ct[slot * TAG_LEN..(slot + 1) * TAG_LEN].copy_from_slice(tag);
        let start = SLOTS * TAG_LEN + slot * SLOT_LEN;
        ct[start..start + SLOT_LEN].copy_from_slice(body);
    }

    #[test]
    fn the_layout_constants_match_the_spec() {
        assert_eq!(kemeleon::CELL_LEN, 1658);
        assert_eq!(FC_HDR_BLOCK, 96);
        // Cell, header block, payload block (118 + 16).
        assert_eq!(kemeleon::CELL_LEN + FC_HDR_BLOCK + 134, SLOT_LEN);
        assert_eq!(FIXED_LEN, 15_360);
    }

    /// The positive controls below use the same helpers on the sending and
    /// the receiving side, so they would pass with a wrong label or a swapped
    /// salt. This restates the schedule of the design, written out with
    /// literal labels and explicit concatenations, and requires the helpers
    /// to agree with it.
    #[test]
    fn the_schedule_is_the_one_the_design_states() {
        let (ctx, tag, dh2, dh3, ss) = ([1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32], [5u8; 32]);
        let cell: Vec<u8> = (0..kemeleon::CELL_LEN).map(|i| (i % 251) as u8).collect();

        // mask_key = HKDF(salt=tag, ikm=DH2, info="epix-channel/fc-mask/v2", 32)
        // mask     = ChaCha20 keystream under mask_key, nonce of 12 zero bytes,
        //            from block 0, 1658 bytes
        // W        = Kemeleon(c) XOR mask
        let mask_key = kdf32("epix-channel/fc-mask/v2", &tag, &dh2);
        let mask = mask_stream(&mask_key);
        let w = mask_cell(&tag, &dh2, &cell);
        assert!((0..1658).all(|i| w[i] == cell[i] ^ mask[i]));
        // The keystream is checked against two things the model does not
        // compute itself. Block 0: the test vector of RFC 8439, appendix A.1,
        // for a key and a nonce of zero bytes.
        let zero_key_block = "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7\
                              da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586";
        assert_eq!(hex(&mask_stream(&[0u8; 32])[..64]), zero_key_block);
        // Block 1 onwards: the AEAD of the same RFC encrypts with this
        // keystream from block 1 (block 0 keys its authenticator), so zeros
        // sealed under mask_key must come out as the mask from byte 64 on.
        let sealed = ChaCha20Poly1305::new(&mask_key.into())
            .encrypt(&[0u8; 12].into(), &[0u8; 1658 - 64][..])
            .unwrap();
        assert_eq!(&mask[64..], &sealed[..1658 - 64]);

        // th1 = SHA-256(ctx | tag | W)
        let transcript = [&ctx[..], &tag[..], &w[..]].concat();
        assert_eq!(transcript.len(), 1722);
        let expected_th1: [u8; 32] = Sha256::digest(&transcript).into();
        assert_eq!(th1(&ctx, &tag, &w), expected_th1);

        // fc_key = HKDF(salt=th1, ikm=DH2 | DH3 | ss, info="epix-channel/fc-hdr/v2", 32)
        let ikm = [&dh2[..], &dh3[..], &ss[..]].concat();
        assert_eq!(
            header_key(&expected_th1, &dh2, &dh3, &ss),
            kdf32("epix-channel/fc-hdr/v2", &expected_th1, &ikm)
        );
        // Each input matters and none can stand in for another.
        assert_ne!(
            header_key(&expected_th1, &dh3, &dh2, &ss),
            header_key(&expected_th1, &dh2, &dh3, &ss)
        );
        assert_ne!(mask_cell(&dh2, &tag, &cell), w);
    }

    #[test]
    fn model_opens_a_first_contact_for_the_right_generation_only() {
        let seed = [9u8; 32];
        let header: [u8; FC_HDR_PLAIN] = std::array::from_fn(|i| i as u8);
        for generation in 0..3 {
            for slot in [0, 3, 7] {
                let mut scanner = Scanner::new(&seed, 3);
                let (tag, body) =
                    seal_first_contact(&scanner.public(generation), &header, 100 + slot as u64);
                let mut ct = random_record(slot as u64);
                place(&mut ct, slot, &tag, &body);
                assert_eq!(
                    scanner.probe_record(&ct),
                    Probe::Opened {
                        slot,
                        generation,
                        header: header.to_vec()
                    }
                );
            }
        }
    }

    #[test]
    fn a_first_contact_for_another_identity_or_a_dropped_generation_does_not_open() {
        let header = [1u8; FC_HDR_PLAIN];
        let sender_view = Scanner::new(&[9u8; 32], 3);
        let (tag, body) = seal_first_contact(&sender_view.public(2), &header, 5);
        let mut ct = random_record(1);
        place(&mut ct, 4, &tag, &body);
        // Another identity.
        assert_eq!(
            Scanner::new(&[10u8; 32], 3).probe_record(&ct),
            Probe::NotMine
        );
        // The same identity after it deleted generation 2.
        assert_eq!(
            Scanner::new(&[9u8; 32], 2).probe_record(&ct),
            Probe::NotMine
        );
    }

    #[test]
    fn one_changed_byte_anywhere_in_the_cell_or_header_closes_the_slot() {
        let header = [2u8; FC_HDR_PLAIN];
        let (tag, body) = seal_first_contact(&Scanner::new(&[9u8; 32], 1).public(0), &header, 6);
        for offset in [
            0,
            700,
            kemeleon::CELL_LEN - 1,
            kemeleon::CELL_LEN,
            kemeleon::CELL_LEN + FC_HDR_BLOCK - 1,
        ] {
            let mut changed = body;
            changed[offset] ^= 1;
            let mut ct = random_record(2);
            place(&mut ct, 0, &tag, &changed);
            assert_eq!(
                Scanner::new(&[9u8; 32], 1).probe_record(&ct),
                Probe::NotMine,
                "offset {offset}"
            );
        }
        // The payload block after the header is not part of the probe.
        let mut changed = body;
        changed[SLOT_LEN - 1] ^= 1;
        let mut ct = random_record(2);
        place(&mut ct, 0, &tag, &changed);
        assert!(matches!(
            Scanner::new(&[9u8; 32], 1).probe_record(&ct),
            Probe::Opened { .. }
        ));
    }

    #[test]
    fn model_counts_the_work_of_spec_14_7() {
        for generations in 1..=4u64 {
            let mut scanner = Scanner::new(&[3u8; 32], generations as usize);
            for record in 0..5 {
                assert_eq!(scanner.probe_record(&random_record(record)), Probe::NotMine);
            }
            let slots = 5 * SLOTS as u64;
            assert_eq!(
                scanner.counters,
                Counters {
                    elligator: slots,
                    x25519: slots * (1 + generations),
                    mask: slots,
                    kemeleon: slots,
                    decaps: slots * generations,
                    hash: slots * generations,
                    header_attempts: slots * generations,
                }
            );
        }
    }

    #[test]
    fn a_short_record_is_malformed_and_costs_nothing() {
        let mut scanner = Scanner::new(&[3u8; 32], 2);
        assert_eq!(
            scanner.probe_record(&[0u8; FIXED_LEN - 1]),
            Probe::Malformed
        );
        assert_eq!(scanner.probe_record(&[]), Probe::Malformed);
        assert_eq!(scanner.counters, Counters::default());
        // The fixed part alone is enough: the probe never reads the body.
        assert_eq!(scanner.probe_record(&[0u8; FIXED_LEN]), Probe::NotMine);
    }

    #[test]
    fn marks_round_trip_through_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("marks");
        assert_eq!(Marks::load(&path).unwrap().len(), 0);
        let mut marks = Marks::default();
        marks.insert([1u8; 16]);
        marks.insert([2u8; 16]);
        marks.insert([1u8; 16]);
        marks.save(&path).unwrap();
        let loaded = Marks::load(&path).unwrap();
        assert_eq!(loaded.len(), 2);
        assert!(
            loaded.contains(&[1u8; 16])
                && loaded.contains(&[2u8; 16])
                && !loaded.contains(&[3u8; 16])
        );
        std::fs::write(&path, [0u8; 17]).unwrap();
        assert!(Marks::load(&path).is_err());
    }
}
