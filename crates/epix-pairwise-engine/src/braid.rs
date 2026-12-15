//! ML-KEM Braid (https://signal.org/docs/specifications/mlkembraid/, §2).
//!
//! One ECX slot holds a complete chunk of any ML-KEM-1024 component. Thus the
//! first Ct1 is also its last chunk and Ek always acknowledges it. A lost
//! message costs a retry of the same component on the next send. The outer
//! ratchet authenticates the entire frame, including its epoch and kind.
//!
//! An epoch in a frame is being negotiated. The message carrying that frame
//! uses the preceding epoch, even when this call emits a fresh output key.

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use libcrux_ml_kem::mlkem1024::incremental as kem;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

const INFO: &[u8] = b"EpixNet-ECX-Braid-v1_MLKEM1024_HMAC-SHA256";
const HEADER_AUTH: &[u8] = b":ekheader";
const CIPHERTEXT_AUTH: &[u8] = b":ciphertext";
const MAC_LEN: usize = 32;
const HEADER_LEN: usize = kem::pk1_len();
const EK_LEN: usize = kem::pk2_len();
const CT1_LEN: usize = kem::Ciphertext1::len();
const CT2_LEN: usize = kem::Ciphertext2::len();
const WIDTH: usize = 1568;

// §2.3 order, with Ek (2) and Ct1Ack (4) unreachable for a one-chunk code.
const EMPTY: u8 = 0;
const HEADER: u8 = 1;
const EK_CT1_ACK: u8 = 3;
const CT1: u8 = 5;
const CT2: u8 = 6;

type Output = (u64, [u8; 32]);

pub(crate) struct Frame {
    pub epoch: u64,
    pub kind: u8,
    pub data: Vec<u8>,
    pub output: Option<Output>,
}

impl Drop for Frame {
    fn drop(&mut self) {
        if let Some((_, key)) = &mut self.output {
            key.zeroize();
        }
    }
}

fn unpad(kind: u8, data: &[u8]) -> Option<&[u8]> {
    let len = match kind {
        EMPTY => 0,
        HEADER => HEADER_LEN + MAC_LEN,
        EK_CT1_ACK => EK_LEN,
        CT1 => CT1_LEN,
        CT2 => CT2_LEN + MAC_LEN,
        _ => return None,
    };
    if data.len() != WIDTH || data[len..].iter().any(|&b| b != 0) {
        return None;
    }
    Some(&data[..len])
}

#[derive(Clone, Serialize, Deserialize)]
struct Secret([u8; 32]);

impl Secret {
    fn sample() -> Option<Self> {
        let mut word = Self([0; 32]);
        getrandom::fill(&mut word.0).ok()?;
        Some(word)
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Auth {
    root: Secret,
    mac: Secret,
}

impl Auth {
    fn derive(root: Option<&[u8]>, input: &[u8; 32], epoch: u64) -> Self {
        // HKDF with no salt uses HashLen zero octets, also for Init at epoch 1.
        let mut keys = Zeroizing::new([0u8; 64]);
        Hkdf::<Sha256>::new(root, input)
            .expand_multi_info(
                &[INFO, b":Authenticator Update", &epoch.to_be_bytes()],
                &mut keys[..],
            )
            .expect("two SHA-256 blocks");
        Self {
            root: Secret(keys[..32].try_into().unwrap()),
            mac: Secret(keys[32..].try_into().unwrap()),
        }
    }

    fn advance(&self, ss: &[u8; 32], epoch: u64) -> (Self, Secret) {
        let mut key = Secret([0; 32]);
        Hkdf::<Sha256>::new(None, ss)
            .expand_multi_info(&[INFO, b":SCKA Key", &epoch.to_be_bytes()], &mut key.0)
            .expect("one SHA-256 block");
        let next = Self::derive(Some(&self.root.0), &key.0, epoch);
        (next, key)
    }

    fn tag(&self, domain: &[u8], epoch: u64, parts: &[&[u8]]) -> Hmac<Sha256> {
        let mut h = Hmac::<Sha256>::new_from_slice(&self.mac.0).expect("valid HMAC key");
        h.update(INFO);
        h.update(domain);
        h.update(&epoch.to_be_bytes());
        for part in parts {
            h.update(part);
        }
        h
    }
}

// Only the two random words are persisted. The compressed FIPS 203 private
// key is dkPKE || t || rho || H(t || rho) || z. The incremental API uses
// rho || H(ek) as the header and t as the vector, in that order on the wire.
type PrivateKey = [u8; kem::COMPRESSED_KEYPAIR_LEN];
const _: () = assert!(kem::COMPRESSED_KEYPAIR_LEN == 2 * EK_LEN + HEADER_LEN + 32);

fn expand(seed: &[Secret; 2]) -> Zeroizing<PrivateKey> {
    let mut coins = Zeroizing::new([0; 64]);
    coins[..32].copy_from_slice(&seed[0].0);
    coins[32..].copy_from_slice(&seed[1].0);
    let mut key = Zeroizing::new([0; kem::COMPRESSED_KEYPAIR_LEN]);
    kem::generate_key_pair_compressed(*coins, &mut key);
    key
}

// Recreate the transient library state from per-epoch coins on demand. This
// keeps the stored state small and independent of the machine's SIMD layout.
struct Encapsulation {
    ct1: kem::Ciphertext1,
    state: Zeroizing<[u8; kem::encaps_state_len()]>,
    ss: Secret,
}

fn encapsulate(header: &[u8], coins: &Secret) -> Option<Encapsulation> {
    let mut state = Zeroizing::new([0; kem::encaps_state_len()]);
    let mut ss = Secret([0; 32]);
    let ct1 = kem::encapsulate1(
        header.get(..HEADER_LEN)?,
        coins.0,
        &mut state[..],
        &mut ss.0,
    )
    .ok()?;
    Some(Encapsulation { ct1, state, ss })
}

#[derive(Clone, Serialize, Deserialize)]
enum Step {
    // Sending the encapsulation key.
    Ready,
    Offering {
        seed: [Secret; 2],
    },
    Vector {
        seed: [Secret; 2],
        ct1: Vec<u8>,
        sent: bool,
    },
    // Sending the ciphertext. Retain the authenticated header to recognize
    // delayed repeats even after the authenticator has advanced.
    Listening,
    Received {
        header: Vec<u8>,
    },
    First {
        header: Vec<u8>,
        coins: Secret,
    },
    Last {
        header: Vec<u8>,
        data: Vec<u8>,
        sent: bool,
    },
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Braid {
    epoch: u64,
    auth: Auth,
    step: Step,
}

impl Braid {
    pub(crate) fn new(initial: &[u8; 32], starts: bool) -> Self {
        Self {
            epoch: 1,
            auth: Auth::derive(None, initial, 1),
            step: if starts { Step::Ready } else { Step::Listening },
        }
    }

    pub(crate) fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Project a restored state onto the role and output count used by
    /// verification/ecx/braid.smt2. A partial component is never durable.
    pub(super) fn issued(&self, starts: bool) -> Option<u64> {
        let previous = self.epoch.checked_sub(1)?;
        let (offering, complete, issued) = match &self.step {
            Step::Ready | Step::Offering { .. } => (true, true, previous),
            Step::Vector { ct1, .. } => (true, ct1.len() == CT1_LEN, previous),
            Step::Listening => (false, true, previous),
            Step::Received { header } => (false, header.len() == HEADER_LEN + MAC_LEN, previous),
            Step::First { header, .. } => (false, header.len() == HEADER_LEN + MAC_LEN, self.epoch),
            Step::Last { header, data, .. } => (
                false,
                header.len() == HEADER_LEN + MAC_LEN && data.len() == CT2_LEN + MAC_LEN,
                self.epoch,
            ),
        };
        let expected = if self.epoch % 2 == 1 { starts } else { !starts };
        (complete && offering == expected).then_some(issued)
    }

    pub(crate) fn send(&mut self) -> Option<Frame> {
        let epoch = self.epoch();
        if epoch == 0 || epoch == u64::MAX {
            return None;
        }
        if matches!(self.step, Step::Ready) {
            self.step = Step::Offering {
                seed: [Secret::sample()?, Secret::sample()?],
            };
        }
        let mut output = None;
        let (kind, data) = match &mut self.step {
            Step::Ready => unreachable!(),
            Step::Offering { seed } => {
                let key = expand(seed);
                let header = &key[2 * EK_LEN..2 * EK_LEN + HEADER_LEN];
                let tag = self
                    .auth
                    .tag(HEADER_AUTH, epoch, &[header])
                    .finalize()
                    .into_bytes();
                (HEADER, [header, &tag[..]].concat())
            }
            Step::Vector { seed, sent, .. } => {
                let key = expand(seed);
                *sent = true;
                (EK_CT1_ACK, key[EK_LEN..2 * EK_LEN].to_vec())
            }
            Step::Listening => (EMPTY, Vec::new()),
            Step::Received { header } => {
                let coins = Secret::sample()?;
                let enc = encapsulate(header, &coins)?;
                let (auth, key) = self.auth.advance(&enc.ss.0, epoch);
                self.auth = auth;
                output = Some((epoch, key.0));
                self.step = Step::First {
                    header: std::mem::take(header),
                    coins,
                };
                (CT1, enc.ct1.value.to_vec())
            }
            Step::First { header, coins } => (CT1, encapsulate(header, coins)?.ct1.value.to_vec()),
            Step::Last { data, sent, .. } => {
                if data.len() != CT2_LEN + MAC_LEN {
                    return None;
                }
                *sent = true;
                (CT2, data.clone())
            }
        };
        Some(Frame {
            epoch,
            kind,
            data,
            output,
        })
    }

    /// None rejects the containing message. Some(None) accepts it without a
    /// new key. Old messages can be opened by the outer skipped-key machinery
    /// but can never advance or roll back this exchange.
    pub(crate) fn receive(&mut self, epoch: u64, kind: u8, data: &[u8]) -> Option<Option<Output>> {
        let data = unpad(kind, data)?;
        if epoch == 0 || epoch == u64::MAX {
            return None;
        }
        if epoch < self.epoch {
            return Some(None);
        }
        if epoch > self.epoch {
            // Only the peer that received our Ct2 can acknowledge a new
            // epoch. It cannot yet send Ct1 because we have sent no header.
            if self.epoch.checked_add(1)? != epoch
                || kind != EMPTY
                || !matches!(self.step, Step::Last { sent: true, .. })
            {
                return None;
            }
            self.epoch = epoch;
            self.step = Step::Ready;
            return Some(None);
        }

        match (&self.step, kind) {
            (Step::Ready | Step::Offering { .. } | Step::Vector { .. }, EMPTY) => {}
            (Step::Offering { seed }, CT1) => {
                self.step = Step::Vector {
                    seed: seed.clone(),
                    ct1: data.to_vec(),
                    sent: false,
                };
            }
            (Step::Vector { ct1, .. }, CT1) if data == ct1 => {}
            (
                Step::Vector {
                    seed,
                    ct1,
                    sent: true,
                },
                CT2,
            ) => {
                let (ct2, tag) = data.split_at(CT2_LEN);
                let first = kem::Ciphertext1 {
                    value: ct1.as_slice().try_into().ok()?,
                };
                let last = kem::Ciphertext2 {
                    value: ct2.try_into().ok()?,
                };
                let ss = Secret(kem::decapsulate_compressed_key(
                    &expand(seed),
                    &first,
                    &last,
                ));
                let (auth, key) = self.auth.advance(&ss.0, epoch);
                // ML-KEM implicit rejection also produces an ss. Only commit
                // the trial authenticator after the complete ciphertext verifies.
                auth.tag(CIPHERTEXT_AUTH, epoch, &[ct1, ct2])
                    .verify_slice(tag)
                    .ok()?;
                self.auth = auth;
                self.step = Step::Listening;
                self.epoch = epoch.checked_add(1)?;
                return Some(Some((epoch, key.0)));
            }
            (Step::Listening, HEADER) => {
                let (header, tag) = data.split_at(HEADER_LEN);
                self.auth
                    .tag(HEADER_AUTH, epoch, &[header])
                    .verify_slice(tag)
                    .ok()?;
                self.step = Step::Received {
                    header: data.to_vec(),
                };
            }
            (
                Step::Received { header } | Step::First { header, .. } | Step::Last { header, .. },
                HEADER,
            ) if data == header => {}
            (Step::First { header, coins }, EK_CT1_ACK) => {
                // Both the hash commitment and the FIPS 203 coefficient
                // bounds are checked before using the received vector.
                kem::validate_pk_bytes(header.get(..HEADER_LEN)?, data).ok()?;
                let enc = encapsulate(header, coins)?;
                let ct2 = kem::encapsulate2(&enc.state, data.try_into().ok()?);
                let tag = self
                    .auth
                    .tag(CIPHERTEXT_AUTH, epoch, &[&enc.ct1.value, &ct2.value])
                    .finalize()
                    .into_bytes();
                self.step = Step::Last {
                    header: header.clone(),
                    data: [&ct2.value[..], &tag[..]].concat(),
                    sent: false,
                };
            }
            (Step::Last { header, .. }, EK_CT1_ACK) => {
                kem::validate_pk_bytes(header.get(..HEADER_LEN)?, data).ok()?;
            }
            _ => return None,
        }
        Some(None)
    }
}

#[cfg(test)]
#[path = "tests/braid.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/braid_model.rs"]
mod model;
