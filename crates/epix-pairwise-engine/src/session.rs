//! The hybrid handshake and the session it starts.
//!
//! A first contact is X3DH over X25519 together with one ML-KEM-1024
//! encapsulation to the recipient's prekey generation. Both enter the header
//! key and the session secret, so neither the content nor "who wrote to whom"
//! falls to someone who stores the pool today and breaks X25519 later. The
//! ML-KEM ciphertext travels Kemeleon-encoded and masked, so a first-contact
//! slot is as random-looking as an established or a dummy slot.
//!
//! After the handshake the Double Ratchet runs as before (symmetric-key ratchet
//! and DH ratchet with skipped-key storage), with a forward-secure tag chain per
//! direction: `tag_i = MAC(tck_i, "tag")` is the slot's public detection tag,
//! `hk_i = MAC(tck_i, "hdr")` encrypts the ratchet header, and
//! `tck_{i+1} = MAC(tck_i, "chain")`.
//!
//! Key schedule for a first contact from A to device B in channel C:
//!
//! ```text
//! ctx    = SHA-256("epix-channel/ctx/v2" | C | SHA-256(bundle_auth_payload_B))
//! (c,ss) = ML-KEM.Encaps(pqk_B)
//! mk     = HKDF(salt=tag, ikm=DH2, info="epix-channel/fc-mask/v2", 32)
//! mask   = ChaCha20(key=mk, nonce=0^12, block 0 onwards), 1658 bytes
//! W      = Kemeleon(c) XOR mask
//! th1    = SHA-256(ctx | tag | W)
//! fc_key = HKDF(salt=th1, ikm=DH2 | DH3 | ss, info="epix-channel/fc-hdr/v2", 32)
//! it_A   = SHA-256("epix-channel/inst/v2" | inst_A)[0..8]
//! th2    = SHA-256(th1 | IK_A | ratchet_pub_A | hs_ms | it_A | 0x02)
//! SK     = HKDF(salt=0xFF^32, ikm=DH1 | DH2 | DH3 | ss | th2, info="epix-channel/pqx3dh/v2", 32)
//! ```
//!
//! with `DH1 = X25519(IK_A, SPK_B)`, `DH2 = X25519(e, IK_B)` and
//! `DH3 = X25519(e, SPK_B)`, where `e` is a fresh key whose Elligator2
//! representative is the slot's `tag`.
//!
//! Every slot is 1888 bytes:
//!
//! | Slot | Contents | Bytes |
//! |---|---|---|
//! | First contact | cell `W` | 1658 |
//! | | AEAD(`fc_key`, AD `th1`: `IK_A` 32, ratchet key 32, `hs_ms` 8, `it_A` 8) | 96 |
//! | | AEAD(message key, AD `th2`: payload 118) | 134 |
//! | Established | AEAD(header key, AD tag: ratchet key 32, `pn` 4, `ns` 4, `kem_kind` 1, `kem_obj` 1568) | 1625 |
//! | | AEAD(message key, AD tag: payload 247) | 263 |
//!
//! `kem_kind` is 0 and `kem_obj` is zeros: they are reserved for a
//! post-quantum ratchet. `fc_key` seals one header only, so its nonce is 12
//! zero bytes.

use crate::bundle::{self, BundleKeys, PrekeySecret};
use crate::crypto::{aead_open, aead_seal, kdf, kdf32, mac};
use crate::{curve, kemeleon, pq};
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

/// Width of every slot of a record.
pub const SLOT_LEN: usize = 1888;
/// Bytes of payload a slot carries. The caller defines their meaning.
pub const SLOT_PAYLOAD: usize = 118;

const CELL: usize = kemeleon::CELL_LEN;
const AEAD_TAG: usize = 16;
const FC_HDR_PLAIN: usize = 32 + 32 + 8 + 8;
const FC_HDR_BLOCK: usize = FC_HDR_PLAIN + AEAD_TAG;
const FC_PAYLOAD_BLOCK: usize = SLOT_PAYLOAD + AEAD_TAG;
const KEM_OBJ: usize = pq::CT_LEN;
const EST_HDR_PLAIN: usize = 32 + 4 + 4 + 1 + KEM_OBJ;
const EST_HDR_BLOCK: usize = EST_HDR_PLAIN + AEAD_TAG;
const EST_PAYLOAD_PLAIN: usize = SLOT_LEN - EST_HDR_BLOCK - AEAD_TAG;
const _: () = assert!(CELL + FC_HDR_BLOCK + FC_PAYLOAD_BLOCK == SLOT_LEN);
const _: () = assert!(EST_HDR_BLOCK == 1625 && EST_PAYLOAD_PLAIN == 247);
const _: () = assert!(SLOT_PAYLOAD <= EST_PAYLOAD_PLAIN);

/// The handshake version. It is part of the transcript and not on the wire.
const HANDSHAKE_VERSION: u8 = 0x02;

const CTX_PREFIX: &[u8] = b"epix-channel/ctx/v2";
const MASK_INFO: &str = "epix-channel/fc-mask/v2";
const FC_HDR_INFO: &str = "epix-channel/fc-hdr/v2";
const SK_INFO: &str = "epix-channel/pqx3dh/v2";
const RK_INFO: &str = "epix-channel/rk/v2";
const MK_INFO: &str = "epix-channel/mk/v2";
const TCK_INFO: &str = "epix-channel/tck/v2";
const EST_NONCE_INFO: &str = "epix-channel/est-hdr-nonce/v2";

/// How many future receive tags a session publishes at once. Equal to
/// [`MAX_SKIP`], so that every record whose tag is registered can also be
/// opened.
const LOOKAHEAD: u32 = 64;
/// Skipped message keys and header keys kept per session, and the largest gap
/// at the head of a chain that a direction can recover from.
const MAX_SKIP: u32 = 64;

/// First-contact material, computed at [`begin`] and used by the first
/// [`seal`].
#[derive(Serialize, Deserialize, Clone, zeroize::ZeroizeOnDrop)]
struct FcPending {
    tag: [u8; 32],
    /// The masked cell `W`.
    cell: Vec<u8>,
    fc_key: [u8; 32],
    th1: [u8; 32],
    th2: [u8; 32],
    ik_a: [u8; 32],
    it_a: [u8; 8],
}

#[derive(Serialize, Deserialize, Clone)]
struct Session {
    /// 0 = initiator, 1 = responder.
    role: u8,
    hs_ms: i64,
    initiator_ik: [u8; 32],
    /// The peer's incarnation tag: the initiator computes it from the bundle it
    /// sealed to, the responder reads it from the opener.
    peer_it: [u8; 8],
    /// Responder only: the ratchet key the opener carried. A record with any
    /// other ratchet key was sealed after the peer read one of ours.
    opener_dh: Option<[u8; 32]>,
    // Double Ratchet
    dhs_priv: [u8; 32],
    dhs_pub: [u8; 32],
    dhr_pub: Option<[u8; 32]>,
    rk: [u8; 32],
    cks: Option<[u8; 32]>,
    ckr: Option<[u8; 32]>,
    ns: u32,
    nr: u32,
    pn: u32,
    // Tag chains
    tck_send: [u8; 32],
    i_send: u32,
    tck_recv: [u8; 32],
    i_recv: u32,
    fc: Option<FcPending>,
    // Skipped keys
    skipped_hk: Vec<(u32, [u8; 32])>,
    skipped_mk: Vec<([u8; 32], u32, [u8; 32])>,
}

impl Drop for Session {
    /// Best-effort wipe of the live secrets when the in-memory copy is dropped.
    /// It cannot reach the serialised copy the node stores.
    fn drop(&mut self) {
        self.dhs_priv.zeroize();
        self.rk.zeroize();
        self.cks.zeroize();
        self.ckr.zeroize();
        self.tck_send.zeroize();
        self.tck_recv.zeroize();
        for (_, hk) in self.skipped_hk.iter_mut() {
            hk.zeroize();
        }
        for (dh, _, mk) in self.skipped_mk.iter_mut() {
            dh.zeroize();
            mk.zeroize();
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Fixed randomness for the current thread. While it is not empty,
    /// `rand32` returns its values in order, so a handshake can be repeated
    /// byte for byte.
    static TEST_RNG: std::cell::RefCell<std::collections::VecDeque<[u8; 32]>> =
        const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
}

#[cfg(test)]
pub(crate) fn set_test_rng(values: Vec<[u8; 32]>) {
    TEST_RNG.with(|r| *r.borrow_mut() = values.into());
}

fn rand32() -> [u8; 32] {
    #[cfg(test)]
    {
        if let Some(v) = TEST_RNG.with(|r| r.borrow_mut().pop_front()) {
            return v;
        }
    }
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("os rng");
    b
}

fn arr32(s: &[u8]) -> [u8; 32] {
    let mut a = [0u8; 32];
    a.copy_from_slice(&s[..32]);
    a
}

fn to_bytes(s: &Session) -> Vec<u8> {
    serde_json::to_vec(s).unwrap_or_default()
}

fn from_bytes(b: &[u8]) -> Option<Session> {
    serde_json::from_slice(b).ok()
}

// --- key schedule -----------------------------------------------------------

fn ctx_of(channel: &str, bundle_hash: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(CTX_PREFIX);
    hasher.update(channel.as_bytes());
    hasher.update(bundle_hash);
    hasher.finalize().into()
}

/// XOR the cell mask over `cell`. Masking and unmasking are the same call.
fn mask_cell(tag: &[u8; 32], dh2: &[u8; 32], cell: &[u8]) -> [u8; CELL] {
    let mut key = kdf32(MASK_INFO, tag, dh2);
    let mut out = [0u8; CELL];
    out.copy_from_slice(&cell[..CELL]);
    ChaCha20::new(&key.into(), &[0u8; 12].into()).apply_keystream(&mut out);
    key.zeroize();
    out
}

fn th1_of(ctx: &[u8; 32], tag: &[u8; 32], cell: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ctx);
    hasher.update(tag);
    hasher.update(cell);
    hasher.finalize().into()
}

fn fc_key_of(th1: &[u8; 32], dh2: &[u8; 32], dh3: &[u8; 32], ss: &[u8; 32]) -> [u8; 32] {
    let mut ikm = [0u8; 96];
    ikm[..32].copy_from_slice(dh2);
    ikm[32..64].copy_from_slice(dh3);
    ikm[64..].copy_from_slice(ss);
    let key = kdf32(FC_HDR_INFO, th1, &ikm);
    ikm.zeroize();
    key
}

fn th2_of(
    th1: &[u8; 32],
    ik_a: &[u8; 32],
    ratchet_pub_a: &[u8; 32],
    hs_ms: i64,
    it_a: &[u8; 8],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(th1);
    hasher.update(ik_a);
    hasher.update(ratchet_pub_a);
    hasher.update(hs_ms.to_le_bytes());
    hasher.update(it_a);
    hasher.update([HANDSHAKE_VERSION]);
    hasher.finalize().into()
}

fn sk_of(
    dh1: &[u8; 32],
    dh2: &[u8; 32],
    dh3: &[u8; 32],
    ss: &[u8; 32],
    th2: &[u8; 32],
) -> [u8; 32] {
    let mut ikm = [0u8; 160];
    ikm[..32].copy_from_slice(dh1);
    ikm[32..64].copy_from_slice(dh2);
    ikm[64..96].copy_from_slice(dh3);
    ikm[96..128].copy_from_slice(ss);
    ikm[128..].copy_from_slice(th2);
    let sk = kdf32(SK_INFO, &[0xFFu8; 32], &ikm);
    ikm.zeroize();
    sk
}

// --- KDF chains -------------------------------------------------------------

fn kdf_rk(rk: &[u8; 32], dh_out: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut out = [0u8; 64];
    kdf(RK_INFO, rk, dh_out, &mut out);
    (arr32(&out[..32]), arr32(&out[32..]))
}

fn kdf_ck(ck: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    (mac(ck, &[2]), mac(ck, &[1])) // (ck', mk)
}

fn mk_keynonce(mk: &[u8; 32]) -> ([u8; 32], [u8; 12]) {
    let mut kn = [0u8; 44];
    kdf(MK_INFO, mk, &[], &mut kn);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&kn[32..44]);
    (arr32(&kn[..32]), nonce)
}

/// The nonce of an established header: a hash of the slot's public tag. Each
/// header key belongs to one tag index, so key and nonce never repeat together.
fn est_nonce(tag: &[u8; 32]) -> [u8; 12] {
    let mut out = [0u8; 12];
    kdf(EST_NONCE_INFO, &[], tag, &mut out);
    out
}

// --- tag chain --------------------------------------------------------------

fn tag_of(tck: &[u8; 32]) -> [u8; 32] {
    mac(tck, b"tag")
}
fn hk_of(tck: &[u8; 32]) -> [u8; 32] {
    mac(tck, b"hdr")
}
fn next_tck(tck: &[u8; 32]) -> [u8; 32] {
    mac(tck, b"chain")
}

/// The receive tags `[base_i .. base_i + LOOKAHEAD)` of a chain.
fn window_tags(base_tck: &[u8; 32], base_i: u32) -> Vec<(u32, [u8; 32])> {
    let mut out = Vec::with_capacity(LOOKAHEAD as usize);
    let mut tck = *base_tck;
    for k in 0..LOOKAHEAD {
        out.push((base_i + k, tag_of(&tck)));
        tck = next_tck(&tck);
    }
    out
}

// --- Double Ratchet ---------------------------------------------------------

/// `None` for a small-order peer ratchet key, whose DH output would make the
/// new chain keys public constants. It is refused before any state changes.
fn dh_ratchet(s: &mut Session, header_dh: [u8; 32]) -> Option<()> {
    let recv_dh = curve::dh_checked(&s.dhs_priv, &header_dh)?;
    s.pn = s.ns;
    s.ns = 0;
    s.nr = 0;
    s.dhr_pub = Some(header_dh);
    let (rk1, ckr) = kdf_rk(&s.rk, &recv_dh);
    s.rk = rk1;
    s.ckr = Some(ckr);
    let new_priv = rand32();
    let new_pub = curve::public_key(&new_priv);
    let (rk2, cks) = kdf_rk(&s.rk, &curve::dh_checked(&new_priv, &header_dh)?);
    s.rk = rk2;
    s.cks = Some(cks);
    s.dhs_priv = new_priv;
    s.dhs_pub = new_pub;
    Some(())
}

fn skip_message_keys(s: &mut Session, until: u32) {
    let Some(dhr) = s.dhr_pub else { return };
    if s.nr + MAX_SKIP < until {
        return; // refuse to skip absurdly far
    }
    while s.nr < until {
        let Some(ckr) = s.ckr else { break };
        let (ckr1, mk) = kdf_ck(&ckr);
        s.ckr = Some(ckr1);
        s.skipped_mk.push((dhr, s.nr, mk));
        s.nr += 1;
    }
    let overflow = s.skipped_mk.len().saturating_sub(MAX_SKIP as usize);
    if overflow > 0 {
        s.skipped_mk.drain(0..overflow);
    }
}

fn take_skipped_mk(s: &mut Session, dhr: &[u8; 32], n: u32) -> Option<[u8; 32]> {
    let pos = s
        .skipped_mk
        .iter()
        .position(|(d, i, _)| d == dhr && *i == n)?;
    Some(s.skipped_mk.remove(pos).2)
}

/// The message key for a ratchet header `(dh, pn, n)`, advancing the state.
fn ratchet_decrypt_key(s: &mut Session, dh: [u8; 32], pn: u32, n: u32) -> Option<[u8; 32]> {
    if let Some(mk) = take_skipped_mk(s, &dh, n) {
        return Some(mk);
    }
    if s.dhr_pub != Some(dh) {
        skip_message_keys(s, pn);
        dh_ratchet(s, dh)?;
    }
    skip_message_keys(s, n);
    // The skip was refused (a gap above MAX_SKIP): fail here, not with a key
    // of the wrong index.
    if s.nr < n {
        return None;
    }
    let ckr = s.ckr?;
    let (ckr1, mk) = kdf_ck(&ckr);
    s.ckr = Some(ckr1);
    s.nr += 1;
    Some(mk)
}

/// The message key for the next send, advancing the sending chain.
fn ratchet_encrypt_key(s: &mut Session) -> Option<([u8; 32], u32, u32, [u8; 32])> {
    let cks = s.cks?;
    let (cks1, mk) = kdf_ck(&cks);
    s.cks = Some(cks1);
    let header = (s.dhs_pub, s.pn, s.ns);
    s.ns += 1;
    Some((header.0, header.1, header.2, mk))
}

/// The header key for receive tag index `i`, advancing or consuming as needed.
fn header_key_for(s: &mut Session, i: u32) -> Option<[u8; 32]> {
    if i < s.i_recv {
        let pos = s.skipped_hk.iter().position(|(j, _)| *j == i)?;
        return Some(s.skipped_hk.remove(pos).1);
    }
    if s.i_recv + MAX_SKIP < i {
        return None;
    }
    while s.i_recv < i {
        let hk = hk_of(&s.tck_recv);
        s.skipped_hk.push((s.i_recv, hk));
        s.tck_recv = next_tck(&s.tck_recv);
        s.i_recv += 1;
    }
    let hk = hk_of(&s.tck_recv);
    s.tck_recv = next_tck(&s.tck_recv);
    s.i_recv += 1;
    let overflow = s.skipped_hk.len().saturating_sub(MAX_SKIP as usize);
    if overflow > 0 {
        s.skipped_hk.drain(0..overflow);
    }
    Some(hk)
}

// --- initiator --------------------------------------------------------------

/// A session the initiator has begun.
pub struct Begun {
    pub session: Vec<u8>,
    /// The receive tags to register for the peer's replies.
    pub recv_tags: Vec<(u32, [u8; 32])>,
    /// The incarnation tag of the device this session was sealed to.
    pub peer_it: [u8; 8],
    /// The initiator's identity key: with `hs_ms`, what sessions are ranked by.
    pub initiator_ik: [u8; 32],
}

/// Encapsulate to `pqk` until the ciphertext has a Kemeleon encoding (about
/// 57% of attempts). Every attempt takes its own randomness from the
/// operating system, for ML-KEM and for the encoder, and wipes it.
fn encapsulate_encodable(pqk: &[u8; pq::PK_LEN]) -> Option<([u8; CELL], [u8; pq::SS_LEN])> {
    loop {
        let mut m = rand32();
        let mut encoder_seed = rand32();
        let (ct, mut ss) = pq::encaps(pqk, &m)?;
        let cell = kemeleon::encode(&ct, &encoder_seed);
        m.zeroize();
        encoder_seed.zeroize();
        if let Some(cell) = cell {
            return Some((cell, ss));
        }
        ss.zeroize();
    }
}

/// Begin a session to the device that published `bundle`, in the channel with
/// address `channel`. `my_inst` is the `inst` of the initiator's own published
/// bundle, and `hs_ms` its clock. `None` when a key of the bundle is unusable.
pub fn begin(
    seed: &[u8; 32],
    my_inst: &[u8; 16],
    bundle: &BundleKeys,
    channel: &str,
    hs_ms: i64,
) -> Option<Begun> {
    // A key whose Elligator2 representative is the slot's tag.
    let (mut eph, tag) = loop {
        let e = rand32();
        if let Some(t) = curve::elligator_encode(&e, rand32()[0]) {
            break (e, t);
        }
    };

    let mut ik_a_priv = bundle::ik_priv(seed);
    let ik_a = curve::public_key(&ik_a_priv);
    let mut dh1 = curve::dh_checked(&ik_a_priv, &bundle.spk)?;
    let mut dh2 = curve::dh_checked(&eph, &bundle.ik)?;
    let mut dh3 = curve::dh_checked(&eph, &bundle.spk)?;
    ik_a_priv.zeroize();
    eph.zeroize();

    let (cell, mut ss) = encapsulate_encodable(&bundle.pqk)?;
    let masked = mask_cell(&tag, &dh2, &cell);
    let ctx = ctx_of(channel, &bundle.hash);
    let th1 = th1_of(&ctx, &tag, &masked);
    let fc_key = fc_key_of(&th1, &dh2, &dh3, &ss);

    let dhs_priv = rand32();
    let dhs_pub = curve::public_key(&dhs_priv);
    let it_a = bundle::incarnation_tag(my_inst);
    let th2 = th2_of(&th1, &ik_a, &dhs_pub, hs_ms, &it_a);
    let mut sk = sk_of(&dh1, &dh2, &dh3, &ss, &th2);
    dh1.zeroize();
    dh2.zeroize();
    dh3.zeroize();
    ss.zeroize();

    // The initiator's first ratchet step is against the peer's prekey.
    let (rk, cks) = kdf_rk(&sk, &curve::dh_checked(&dhs_priv, &bundle.spk)?);
    let tck_send = kdf32(TCK_INFO, &sk, b"a2b");
    let tck_recv = kdf32(TCK_INFO, &sk, b"b2a");
    sk.zeroize();
    let recv_tags = window_tags(&tck_recv, 0);
    let peer_it = bundle::incarnation_tag(&bundle.inst);

    let session = Session {
        role: 0,
        hs_ms,
        initiator_ik: ik_a,
        peer_it,
        opener_dh: None,
        dhs_priv,
        dhs_pub,
        dhr_pub: Some(bundle.spk),
        rk,
        cks: Some(cks),
        ckr: None,
        ns: 0,
        nr: 0,
        pn: 0,
        tck_send,
        i_send: 0,
        tck_recv,
        i_recv: 0,
        fc: Some(FcPending {
            tag,
            cell: masked.to_vec(),
            fc_key,
            th1,
            th2,
            ik_a,
            it_a,
        }),
        skipped_hk: Vec::new(),
        skipped_mk: Vec::new(),
    };
    Some(Begun {
        session: to_bytes(&session),
        recv_tags,
        peer_it,
        initiator_ik: ik_a,
    })
}

// --- sealing ----------------------------------------------------------------

/// One sealed slot.
pub struct SealedSlot {
    pub tag: [u8; 32],
    /// [`SLOT_LEN`] bytes.
    pub slot: Vec<u8>,
    pub session_after: Vec<u8>,
    /// Whether this slot carries the handshake. Only a session's first slot
    /// does.
    pub first_contact: bool,
}

fn padded(payload: &[u8], width: usize) -> Option<Vec<u8>> {
    if payload.len() > SLOT_PAYLOAD {
        return None;
    }
    let mut out = vec![0u8; width];
    out[..payload.len()].copy_from_slice(payload);
    Some(out)
}

/// Seal `payload` (at most [`SLOT_PAYLOAD`] bytes; shorter is padded with
/// zeros) into the next slot of a session. The session decides whether this is
/// its first contact.
pub fn seal(session_bytes: &[u8], payload: &[u8]) -> Option<SealedSlot> {
    let mut s = from_bytes(session_bytes)?;
    let mut slot = Vec::with_capacity(SLOT_LEN);

    if let Some(fc) = s.fc.take() {
        let (dhs_pub, _pn, _ns, mut mk) = ratchet_encrypt_key(&mut s)?; // n = 0
        let mut header = [0u8; FC_HDR_PLAIN];
        header[..32].copy_from_slice(&fc.ik_a);
        header[32..64].copy_from_slice(&dhs_pub);
        header[64..72].copy_from_slice(&s.hs_ms.to_le_bytes());
        header[72..].copy_from_slice(&fc.it_a);
        let (mut mk_key, mk_nonce) = mk_keynonce(&mk);
        slot.extend_from_slice(&fc.cell);
        slot.extend_from_slice(&aead_seal(&fc.fc_key, &[0u8; 12], &fc.th1, &header));
        slot.extend_from_slice(&aead_seal(
            &mk_key,
            &mk_nonce,
            &fc.th2,
            &padded(payload, SLOT_PAYLOAD)?,
        ));
        mk.zeroize();
        mk_key.zeroize();
        if slot.len() != SLOT_LEN {
            return None;
        }
        return Some(SealedSlot {
            tag: fc.tag,
            slot,
            session_after: to_bytes(&s),
            first_contact: true,
        });
    }

    let tag = tag_of(&s.tck_send);
    let mut hk = hk_of(&s.tck_send);
    s.tck_send = next_tck(&s.tck_send);
    s.i_send += 1;
    let (dhs_pub, pn, ns, mut mk) = ratchet_encrypt_key(&mut s)?;
    let mut header = vec![0u8; EST_HDR_PLAIN];
    header[..32].copy_from_slice(&dhs_pub);
    header[32..36].copy_from_slice(&pn.to_le_bytes());
    header[36..40].copy_from_slice(&ns.to_le_bytes());
    // header[40] is kem_kind (0), the rest kem_obj (zeros): reserved.
    let (mut mk_key, mk_nonce) = mk_keynonce(&mk);
    slot.extend_from_slice(&aead_seal(&hk, &est_nonce(&tag), &tag, &header));
    slot.extend_from_slice(&aead_seal(
        &mk_key,
        &mk_nonce,
        &tag,
        &padded(payload, EST_PAYLOAD_PLAIN)?,
    ));
    hk.zeroize();
    mk.zeroize();
    mk_key.zeroize();
    if slot.len() != SLOT_LEN {
        return None;
    }
    Some(SealedSlot {
        tag,
        slot,
        session_after: to_bytes(&s),
        first_contact: false,
    })
}

// --- receiving a first contact ------------------------------------------------

/// The identity key of a receiving device, kept ready for the exchanges of a
/// pool scan.
pub struct Receiver {
    ik: curve::DhSecret,
}

impl Receiver {
    pub fn new(seed: &[u8; 32]) -> Self {
        let mut ik_priv = bundle::ik_priv(seed);
        let ik = curve::DhSecret::new(&ik_priv);
        ik_priv.zeroize();
        Receiver { ik }
    }

    /// The part of the first-contact probe of one slot that does not depend on
    /// a prekey generation: decode the tag to the sender's fresh key, exchange
    /// with the identity key, unmask the cell and decode the ML-KEM
    /// ciphertext. `None` for a slot that is too short or whose tag decodes to
    /// a point of small order, which no honest sender produces.
    pub fn probe(&self, tag: &[u8; 32], slot: &[u8]) -> Option<Probe> {
        if slot.len() < SLOT_LEN {
            return None;
        }
        let eph = curve::elligator_decode(tag)?;
        let dh2 = self.ik.dh(&eph);
        if dh2 == [0u8; 32] {
            return None;
        }
        let mut cell = mask_cell(tag, &dh2, &slot[..CELL]);
        let ciphertext = kemeleon::decode(&cell);
        cell.zeroize();
        Some(Probe {
            eph,
            dh2,
            ciphertext,
        })
    }
}

/// What [`Receiver::probe`] found for one slot. It is tried against each
/// prekey generation with [`open_first`].
pub struct Probe {
    eph: [u8; 32],
    dh2: [u8; 32],
    ciphertext: [u8; pq::CT_LEN],
}

impl Drop for Probe {
    fn drop(&mut self) {
        self.dh2.zeroize();
    }
}

/// One prekey generation, expanded and kept ready for a pool scan.
pub struct Prekey {
    pub pk_idx: u32,
    spk_priv: [u8; 32],
    spk: curve::DhSecret,
    pq: pq::PqSecret,
    /// [`bundle::bundle_hash`] of the bundle this generation was published
    /// under.
    bundle_hash: [u8; 32],
}

impl Prekey {
    pub fn new(pk_idx: u32, secret: &PrekeySecret, bundle_hash: [u8; 32]) -> Self {
        Prekey {
            pk_idx,
            spk_priv: secret.spk_priv,
            spk: curve::DhSecret::new(&secret.spk_priv),
            pq: pq::PqSecret::from_seed(&secret.pq_seed),
            bundle_hash,
        }
    }
}

impl Drop for Prekey {
    fn drop(&mut self) {
        self.spk_priv.zeroize();
    }
}

/// A first contact that opened.
pub struct OpenedFirst {
    pub session: Vec<u8>,
    /// The sender's identity key, bound into the transcript. The node must
    /// find it in a published bundle before it trusts who the sender is.
    pub ik_a: [u8; 32],
    /// The sender's handshake time.
    pub hs_ms: i64,
    /// The sender's incarnation tag at sealing time.
    pub it_a: [u8; 8],
    pub payload: [u8; SLOT_PAYLOAD],
    /// The receive tags to register for the sender's next records.
    pub next_recv_tags: Vec<(u32, [u8; 32])>,
}

/// Try one slot as a first contact to `prekey` in `channel`. There is no
/// cheaper test than this: a check that worked without the ML-KEM secret would
/// work for an attacker too. `None` when the slot is not a first contact for
/// this generation in this channel.
pub fn open_first(
    prekey: &Prekey,
    channel: &str,
    tag: &[u8; 32],
    slot: &[u8],
    probe: &Probe,
) -> Option<OpenedFirst> {
    if slot.len() < SLOT_LEN {
        return None;
    }
    let cell = &slot[..CELL];
    let header_block = &slot[CELL..CELL + FC_HDR_BLOCK];
    let payload_block = &slot[CELL + FC_HDR_BLOCK..SLOT_LEN];

    // The fresh key is not of small order (the probe checked), so neither is
    // this exchange.
    let mut dh3 = prekey.spk.dh(&probe.eph);
    let mut ss = prekey.pq.decaps(&probe.ciphertext);
    let ctx = ctx_of(channel, &prekey.bundle_hash);
    let th1 = th1_of(&ctx, tag, cell);
    let mut fc_key = fc_key_of(&th1, &probe.dh2, &dh3, &ss);
    let header = aead_open(&fc_key, &[0u8; 12], &th1, header_block);
    fc_key.zeroize();
    let Some(header) = header.filter(|h| h.len() == FC_HDR_PLAIN) else {
        dh3.zeroize();
        ss.zeroize();
        return None;
    };
    let ik_a = arr32(&header[..32]);
    let ratchet_pub_a = arr32(&header[32..64]);
    let hs_ms = i64::from_le_bytes(header[64..72].try_into().ok()?);
    let mut it_a = [0u8; 8];
    it_a.copy_from_slice(&header[72..80]);

    // A small-order identity key needs no private key to produce DH1.
    let dh1 = curve::dh_checked(&prekey.spk_priv, &ik_a);
    let Some(mut dh1) = dh1 else {
        dh3.zeroize();
        ss.zeroize();
        return None;
    };
    let th2 = th2_of(&th1, &ik_a, &ratchet_pub_a, hs_ms, &it_a);
    let mut sk = sk_of(&dh1, &probe.dh2, &dh3, &ss, &th2);
    dh1.zeroize();
    dh3.zeroize();
    ss.zeroize();

    // The responder's ratchet starts on the prekey itself and steps off it
    // when it reads the opener, below.
    let mut s = Session {
        role: 1,
        hs_ms,
        initiator_ik: ik_a,
        peer_it: it_a,
        opener_dh: Some(ratchet_pub_a),
        dhs_priv: prekey.spk_priv,
        dhs_pub: curve::public_key(&prekey.spk_priv),
        dhr_pub: None,
        rk: sk,
        cks: None,
        ckr: None,
        ns: 0,
        nr: 0,
        pn: 0,
        tck_send: kdf32(TCK_INFO, &sk, b"b2a"),
        i_send: 0,
        tck_recv: kdf32(TCK_INFO, &sk, b"a2b"),
        i_recv: 0,
        fc: None,
        skipped_hk: Vec::new(),
        skipped_mk: Vec::new(),
    };
    sk.zeroize();
    let mut mk = ratchet_decrypt_key(&mut s, ratchet_pub_a, 0, 0)?;
    let (mut mk_key, mk_nonce) = mk_keynonce(&mk);
    let plain = aead_open(&mk_key, &mk_nonce, &th2, payload_block);
    mk.zeroize();
    mk_key.zeroize();
    let plain = plain.filter(|p| p.len() == SLOT_PAYLOAD)?;
    let mut payload = [0u8; SLOT_PAYLOAD];
    payload.copy_from_slice(&plain);

    let next_recv_tags = window_tags(&s.tck_recv, s.i_recv);
    Some(OpenedFirst {
        session: to_bytes(&s),
        ik_a,
        hs_ms,
        it_a,
        payload,
        next_recv_tags,
    })
}

// --- receiving on a session ---------------------------------------------------

/// A slot opened on an existing session.
pub struct Opened {
    pub session_after: Vec<u8>,
    pub payload: [u8; SLOT_PAYLOAD],
    pub next_recv_tags: Vec<(u32, [u8; 32])>,
    /// Records known to exist on this session that have not arrived yet.
    pub pending: u32,
    /// On a session the peer opened: whether this record's ratchet key differs
    /// from the opener's, which means the peer sealed it after reading one of
    /// this node's records. Always true on a session this node opened.
    pub peer_holds_session: bool,
}

/// Open the slot whose `tag` matched receive index `n` of a session.
pub fn open(session_bytes: &[u8], n: u32, tag: &[u8; 32], slot: &[u8]) -> Option<Opened> {
    let mut s = from_bytes(session_bytes)?;
    if slot.len() < SLOT_LEN {
        return None;
    }
    let mut hk = header_key_for(&mut s, n)?;
    let header = aead_open(&hk, &est_nonce(tag), tag, &slot[..EST_HDR_BLOCK]);
    hk.zeroize();
    let header = header.filter(|h| h.len() == EST_HDR_PLAIN)?;
    let dh = arr32(&header[..32]);
    let pn = u32::from_le_bytes(header[32..36].try_into().ok()?);
    let ns = u32::from_le_bytes(header[36..40].try_into().ok()?);
    let mut mk = ratchet_decrypt_key(&mut s, dh, pn, ns)?;
    let (mut mk_key, mk_nonce) = mk_keynonce(&mk);
    let plain = aead_open(&mk_key, &mk_nonce, tag, &slot[EST_HDR_BLOCK..SLOT_LEN]);
    mk.zeroize();
    mk_key.zeroize();
    let plain = plain.filter(|p| p.len() == EST_PAYLOAD_PLAIN)?;
    let mut payload = [0u8; SLOT_PAYLOAD];
    payload.copy_from_slice(&plain[..SLOT_PAYLOAD]);

    let peer_holds_session = s.role == 0 || s.opener_dh != Some(dh);
    let pending = s.skipped_mk.len() as u32;
    let next_recv_tags = window_tags(&s.tck_recv, s.i_recv);
    Some(Opened {
        session_after: to_bytes(&s),
        payload,
        next_recv_tags,
        pending,
        peer_holds_session,
    })
}

/// What the node stores beside a session to rank and gate it, read from the
/// session itself.
pub struct SessionFacts {
    /// Whether this node opened the session.
    pub initiator: bool,
    pub hs_ms: i64,
    pub initiator_ik: [u8; 32],
    pub peer_it: [u8; 8],
    /// Whether the session still has its first contact to send.
    pub first_contact_pending: bool,
}

pub fn facts(session_bytes: &[u8]) -> Option<SessionFacts> {
    let s = from_bytes(session_bytes)?;
    Some(SessionFacts {
        initiator: s.role == 0,
        hs_ms: s.hs_ms,
        initiator_ik: s.initiator_ik,
        peer_it: s.peer_it,
        first_contact_pending: s.fc.is_some(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::bundle_keys;
    use crate::bundle::tests::{rand32, signed_bundle};

    const CHANNEL: &str = "epix1xauthduuyn63k6kj54jzgp4l8nnjlhrsyaku8c";
    const OTHER_CHANNEL: &str = "epix1pvta40a8d944w3npr9ztqrfh3wec53hh2je4fa";

    struct Device {
        seed: [u8; 32],
        inst: [u8; 16],
        bundle: serde_json::Value,
        receiver: Receiver,
        prekey: Prekey,
    }

    fn device(xid: &str, pk_idx: u32) -> Device {
        let seed = rand32();
        let mut inst = [0u8; 16];
        inst.copy_from_slice(&rand32()[..16]);
        let (bundle, secret) = signed_bundle(&seed, xid, pk_idx, 3000, &inst);
        let hash = bundle::bundle_hash(&bundle).unwrap();
        Device {
            seed,
            inst,
            receiver: Receiver::new(&seed),
            prekey: Prekey::new(pk_idx, &secret, hash),
            bundle,
        }
    }

    fn payload(fill: u8) -> [u8; SLOT_PAYLOAD] {
        let mut p = [fill; SLOT_PAYLOAD];
        p[0] = 1;
        p
    }

    fn find_n(window: &[(u32, [u8; 32])], tag: &[u8; 32]) -> Option<u32> {
        window.iter().find(|(_, t)| t == tag).map(|(n, _)| *n)
    }

    /// A opens to B: the begun session, the sealed opener and B's result.
    fn first_contact(
        a: &Device,
        b: &Device,
        fill: u8,
    ) -> (Vec<u8>, Begun, SealedSlot, OpenedFirst) {
        let begun = begin(
            &a.seed,
            &a.inst,
            &bundle_keys(&b.bundle).unwrap(),
            CHANNEL,
            1_700_000,
        )
        .unwrap();
        let sealed = seal(&begun.session, &payload(fill)).unwrap();
        let probe = b.receiver.probe(&sealed.tag, &sealed.slot).unwrap();
        let opened = open_first(&b.prekey, CHANNEL, &sealed.tag, &sealed.slot, &probe).unwrap();
        (sealed.session_after.clone(), begun, sealed, opened)
    }

    #[test]
    fn a_first_contact_opens_and_the_conversation_ratchets() {
        let (alice, bob) = (device("alice.epix", 1), device("bob.epix", 4));
        let (mut a_sess, begun, sealed, opened) = first_contact(&alice, &bob, 7);
        assert!(sealed.first_contact);
        assert_eq!(sealed.slot.len(), SLOT_LEN);
        assert_eq!(opened.payload, payload(7));
        assert_eq!(
            opened.ik_a,
            curve::public_key(&bundle::ik_priv(&alice.seed))
        );
        assert_eq!(opened.ik_a, begun.initiator_ik);
        assert_eq!(opened.hs_ms, 1_700_000);
        assert_eq!(opened.it_a, bundle::incarnation_tag(&alice.inst));
        assert_eq!(begun.peer_it, bundle::incarnation_tag(&bob.inst));

        // Both sides hold the same facts about the session.
        let (fa, fb) = (facts(&a_sess).unwrap(), facts(&opened.session).unwrap());
        assert!(fa.initiator && !fb.initiator);
        assert_eq!((fa.hs_ms, fa.initiator_ik), (fb.hs_ms, fb.initiator_ik));
        assert!(!fa.first_contact_pending);
        assert!(facts(&begun.session).unwrap().first_contact_pending);

        let mut b_sess = opened.session;
        let mut a_window = begun.recv_tags;
        let mut b_window = opened.next_recv_tags;

        // A second record from Alice before Bob has answered still carries the
        // opener's ratchet key.
        let again = seal(&a_sess, &payload(8)).unwrap();
        assert!(!again.first_contact);
        a_sess = again.session_after;
        let n = find_n(&b_window, &again.tag).unwrap();
        let got = open(&b_sess, n, &again.tag, &again.slot).unwrap();
        assert_eq!(got.payload, payload(8));
        assert!(
            !got.peer_holds_session,
            "Alice has not read anything of Bob's yet"
        );
        b_sess = got.session_after;
        b_window = got.next_recv_tags;

        for round in 0..4u8 {
            let reply = seal(&b_sess, &payload(20 + round)).unwrap();
            assert_eq!(reply.slot.len(), SLOT_LEN);
            b_sess = reply.session_after;
            let n = find_n(&a_window, &reply.tag).expect("reply tag is in Alice's window");
            let got = open(&a_sess, n, &reply.tag, &reply.slot).unwrap();
            assert_eq!(got.payload, payload(20 + round));
            assert!(got.peer_holds_session);
            a_sess = got.session_after;
            a_window = got.next_recv_tags;

            let next = seal(&a_sess, &payload(40 + round)).unwrap();
            a_sess = next.session_after;
            let n = find_n(&b_window, &next.tag).expect("tag is in Bob's window");
            let got = open(&b_sess, n, &next.tag, &next.slot).unwrap();
            assert_eq!(got.payload, payload(40 + round));
            assert!(
                got.peer_holds_session,
                "sealed after Alice read Bob's reply"
            );
            b_sess = got.session_after;
            b_window = got.next_recv_tags;
        }
    }

    #[test]
    fn records_out_of_order_open_within_the_window() {
        let (alice, bob) = (device("alice.epix", 1), device("bob.epix", 1));
        let (a_sess, begun, _, opened) = first_contact(&alice, &bob, 1);
        let mut b_sess = opened.session;
        let mut sent = Vec::new();
        for i in 0..3u8 {
            let s = seal(&b_sess, &payload(i)).unwrap();
            b_sess = s.session_after.clone();
            sent.push(s);
        }
        let mut a_sess = a_sess;
        let mut window = begun.recv_tags;
        for i in [2usize, 0, 1] {
            let n = find_n(&window, &sent[i].tag).unwrap();
            let got = open(&a_sess, n, &sent[i].tag, &sent[i].slot).unwrap();
            assert_eq!(got.payload, payload(i as u8));
            a_sess = got.session_after;
            // Tags below the window stay registered at the node; here the
            // window is rebuilt from the session, so keep the old ones too.
            let mut next = got.next_recv_tags;
            next.extend(window);
            window = next;
        }
        // A slot cannot be opened twice.
        let n = find_n(&window, &sent[0].tag).unwrap();
        assert!(open(&a_sess, n, &sent[0].tag, &sent[0].slot).is_none());
    }

    #[test]
    fn an_opener_opens_only_for_its_device_generation_and_channel() {
        let (alice, bob) = (device("alice.epix", 1), device("bob.epix", 4));
        let (_, _, sealed, _) = first_contact(&alice, &bob, 3);
        let probe = bob.receiver.probe(&sealed.tag, &sealed.slot).unwrap();

        // Another channel: the same bytes do not open.
        assert!(open_first(
            &bob.prekey,
            OTHER_CHANNEL,
            &sealed.tag,
            &sealed.slot,
            &probe
        )
        .is_none());

        // Another device of any name.
        let carol = device("carol.epix", 4);
        let carol_probe = carol.receiver.probe(&sealed.tag, &sealed.slot).unwrap();
        assert!(open_first(
            &carol.prekey,
            CHANNEL,
            &sealed.tag,
            &sealed.slot,
            &carol_probe
        )
        .is_none());

        // Bob's identity key with another generation of Bob's.
        let (other_bundle, other_secret) = signed_bundle(&bob.seed, "bob.epix", 5, 3008, &bob.inst);
        let other = Prekey::new(
            5,
            &other_secret,
            bundle::bundle_hash(&other_bundle).unwrap(),
        );
        assert!(open_first(&other, CHANNEL, &sealed.tag, &sealed.slot, &probe).is_none());

        // The right prekey under another bundle hash (a bundle with the same
        // keys and another signed field): the transcript names the bundle.
        let relabelled = Prekey {
            pk_idx: 4,
            spk_priv: bob.prekey.spk_priv,
            spk: curve::DhSecret::new(&bob.prekey.spk_priv),
            pq: pq::PqSecret::from_seed(&[0u8; 64]),
            bundle_hash: [9u8; 32],
        };
        assert!(open_first(&relabelled, CHANNEL, &sealed.tag, &sealed.slot, &probe).is_none());

        // And the positive control.
        assert!(open_first(&bob.prekey, CHANNEL, &sealed.tag, &sealed.slot, &probe).is_some());
    }

    /// Someone who holds every X25519 private key of the receiver (identity
    /// key and prekey) but not the ML-KEM seed opens neither the header nor
    /// the payload.
    #[test]
    fn every_x25519_key_without_the_ml_kem_seed_opens_nothing() {
        let (alice, bob) = (device("alice.epix", 1), device("bob.epix", 4));
        let (_, _, sealed, _) = first_contact(&alice, &bob, 3);
        let probe = bob.receiver.probe(&sealed.tag, &sealed.slot).unwrap();
        let attacker = Prekey {
            pk_idx: 4,
            spk_priv: bob.prekey.spk_priv,
            spk: curve::DhSecret::new(&bob.prekey.spk_priv),
            pq: pq::PqSecret::from_seed(&[0x55u8; 64]),
            bundle_hash: bob.prekey.bundle_hash,
        };
        assert!(open_first(&attacker, CHANNEL, &sealed.tag, &sealed.slot, &probe).is_none());
    }

    #[test]
    fn one_changed_byte_anywhere_closes_a_slot() {
        let (alice, bob) = (device("alice.epix", 1), device("bob.epix", 4));
        let (a_sess, begun, sealed, opened) = first_contact(&alice, &bob, 3);
        for at in [
            0,
            700,
            CELL - 1,
            CELL,
            CELL + 50,
            CELL + FC_HDR_BLOCK,
            SLOT_LEN - 1,
        ] {
            let mut changed = sealed.slot.clone();
            changed[at] ^= 1;
            let probe = bob.receiver.probe(&sealed.tag, &changed).unwrap();
            assert!(
                open_first(&bob.prekey, CHANNEL, &sealed.tag, &changed, &probe).is_none(),
                "offset {at}"
            );
        }
        // An established slot.
        let reply = seal(&opened.session, &payload(5)).unwrap();
        let n = find_n(&begun.recv_tags, &reply.tag).unwrap();
        for at in [0, 40, EST_HDR_BLOCK - 1, EST_HDR_BLOCK, SLOT_LEN - 1] {
            let mut changed = reply.slot.clone();
            changed[at] ^= 1;
            assert!(
                open(&a_sess, n, &reply.tag, &changed).is_none(),
                "offset {at}"
            );
        }
        assert!(open(&a_sess, n, &reply.tag, &reply.slot).is_some());
    }

    #[test]
    fn a_small_order_key_is_refused_at_every_entry() {
        let (alice, bob) = (device("alice.epix", 1), device("bob.epix", 4));
        // A tag that decodes to a point of small order gives no probe.
        let slot = vec![0u8; SLOT_LEN];
        assert!(bob.receiver.probe(&[0u8; 32], &slot).is_none());
        // A bundle with a small-order key gives no keys, so no session.
        let mut weak = bob.bundle.clone();
        weak["spk"] = serde_json::json!(bundle::b64(&[0u8; 32]));
        assert!(bundle_keys(&weak).is_none());
        // A short slot.
        assert!(bob
            .receiver
            .probe(&[1u8; 32], &slot[..SLOT_LEN - 1])
            .is_none());
        let _ = alice;
    }

    #[test]
    fn a_payload_that_is_too_long_is_refused_and_a_short_one_is_padded() {
        let (alice, bob) = (device("alice.epix", 1), device("bob.epix", 4));
        let begun = begin(
            &alice.seed,
            &alice.inst,
            &bundle_keys(&bob.bundle).unwrap(),
            CHANNEL,
            5,
        )
        .unwrap();
        assert!(seal(&begun.session, &[1u8; SLOT_PAYLOAD + 1]).is_none());
        let sealed = seal(&begun.session, &[9u8; 10]).unwrap();
        let probe = bob.receiver.probe(&sealed.tag, &sealed.slot).unwrap();
        let opened = open_first(&bob.prekey, CHANNEL, &sealed.tag, &sealed.slot, &probe).unwrap();
        assert_eq!(&opened.payload[..10], &[9u8; 10]);
        assert!(opened.payload[10..].iter().all(|&b| b == 0));
    }

    /// The key schedule, restated with literal labels and explicit
    /// concatenations, against the helpers the handshake uses.
    #[test]
    fn the_key_schedule_is_the_one_the_design_states() {
        let (channel, bundle_hash) = (CHANNEL, [1u8; 32]);
        let (tag, dh1, dh2, dh3, ss) = ([2u8; 32], [3u8; 32], [4u8; 32], [5u8; 32], [6u8; 32]);
        let cell: Vec<u8> = (0..CELL).map(|i| (i % 251) as u8).collect();

        let mut ctx_input = b"epix-channel/ctx/v2".to_vec();
        ctx_input.extend_from_slice(channel.as_bytes());
        ctx_input.extend_from_slice(&bundle_hash);
        let ctx: [u8; 32] = Sha256::digest(&ctx_input).into();
        assert_eq!(ctx_of(channel, &bundle_hash), ctx);

        let mk = kdf32("epix-channel/fc-mask/v2", &tag, &dh2);
        let mut stream = [0u8; CELL];
        ChaCha20::new(&mk.into(), &[0u8; 12].into()).apply_keystream(&mut stream);
        let w = mask_cell(&tag, &dh2, &cell);
        assert!((0..CELL).all(|i| w[i] == cell[i] ^ stream[i]));
        assert_eq!(
            &mask_cell(&tag, &dh2, &w)[..],
            &cell[..],
            "unmasking is the same call"
        );

        let th1: [u8; 32] = Sha256::digest([&ctx[..], &tag[..], &w[..]].concat()).into();
        assert_eq!(th1_of(&ctx, &tag, &w), th1);

        let fc_key = kdf32(
            "epix-channel/fc-hdr/v2",
            &th1,
            &[&dh2[..], &dh3[..], &ss[..]].concat(),
        );
        assert_eq!(fc_key_of(&th1, &dh2, &dh3, &ss), fc_key);

        let (ik_a, ratchet_pub, hs_ms, it_a) =
            ([7u8; 32], [8u8; 32], 0x0102_0304_0506_0708i64, [9u8; 8]);
        let th2: [u8; 32] = Sha256::digest(
            [
                &th1[..],
                &ik_a[..],
                &ratchet_pub[..],
                &[0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01][..],
                &it_a[..],
                &[0x02][..],
            ]
            .concat(),
        )
        .into();
        assert_eq!(th2_of(&th1, &ik_a, &ratchet_pub, hs_ms, &it_a), th2);

        let sk = kdf32(
            "epix-channel/pqx3dh/v2",
            &[0xFF; 32],
            &[&dh1[..], &dh2[..], &dh3[..], &ss[..], &th2[..]].concat(),
        );
        assert_eq!(sk_of(&dh1, &dh2, &dh3, &ss, &th2), sk);
        // No input can stand in for another.
        assert_ne!(sk_of(&dh2, &dh1, &dh3, &ss, &th2), sk);
        assert_ne!(fc_key_of(&th1, &dh3, &dh2, &ss), fc_key);
    }

    /// With the randomness fixed, a handshake is the same bytes every time, so
    /// a change to the schedule or the layout shows as a changed digest.
    #[test]
    fn a_handshake_with_fixed_randomness_is_reproducible() {
        let seed_a = [0x11u8; 32];
        let seed_b = [0x22u8; 32];
        let secret = PrekeySecret::generate(&seed_b, &[0x33u8; 32], 2);
        let mut bundle = bundle::build_bundle(&seed_b, "bob.epix", &secret, 2, 3000, &[0x44u8; 16]);
        bundle["auth"] = serde_json::json!("epix1xauthduuyn63k6kj54jzgp4l8nnjlhrsyaku8c");
        let keys = bundle_keys(&bundle).unwrap();
        let run = || {
            // Enough fixed draws for the tag search, the encapsulation
            // attempts and the ratchet key.
            set_test_rng(
                (0..200u8)
                    .map(|i| [i.wrapping_mul(7).wrapping_add(1); 32])
                    .collect(),
            );
            let begun = begin(&seed_a, &[0x55u8; 16], &keys, CHANNEL, 1_234_567).unwrap();
            let sealed = seal(&begun.session, &payload(9)).unwrap();
            set_test_rng(Vec::new());
            (sealed.tag, sealed.slot)
        };
        let (tag, slot) = run();
        assert_eq!((tag, slot.clone()), run());
        // The wire bytes of a first contact, frozen. A deliberate change to
        // the schedule or the slot layout changes this value: print the new
        // one with `-- --nocapture` and paste it.
        let digest = hex::encode(Sha256::digest([&tag[..], &slot[..]].concat()));
        println!("first-contact digest: {digest}");
        assert_eq!(
            digest,
            "dae2fd03d7b24d3c6506cc0a8539bca31883ad4bf02f487b421f05500fffc0f2"
        );
        let receiver = Receiver::new(&seed_b);
        let prekey = Prekey::new(2, &secret, keys.hash);
        let probe = receiver.probe(&tag, &slot).unwrap();
        let opened = open_first(&prekey, CHANNEL, &tag, &slot, &probe).unwrap();
        assert_eq!(opened.payload, payload(9));
        assert_eq!(opened.hs_ms, 1_234_567);
    }
}
