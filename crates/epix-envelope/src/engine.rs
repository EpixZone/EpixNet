//! The interface between the envelope layer and the pairwise crypto engine.
//!
//! The envelope layer packs a send into slots, one per recipient device, and
//! scans the slots of inbound records. The engine seals and opens one slot at a
//! time and owns everything about keys: the published bundle, the handshake of
//! a first contact, and the ratchet of a session. The node owns persistence:
//! every piece of engine state crosses this boundary as an opaque blob.
//!
//! A slot carries [`SLOT_PAYLOAD`] bytes whose meaning the envelope layer
//! defines ([`crate::multislot`]).

use serde_json::Value;

/// Width of every slot of a record.
pub const SLOT_LEN: usize = 1888;
/// Bytes of payload one slot carries.
pub const SLOT_PAYLOAD: usize = 118;

/// An identity's secret seed. The node derives it from the master seed; the
/// engine derives the device's permanent identity key from it. It never
/// leaves the node and is wiped from memory when dropped.
#[derive(Clone, zeroize::ZeroizeOnDrop)]
pub struct IdentitySecret {
    pub seed: [u8; 32],
}

impl IdentitySecret {
    pub fn new(seed: [u8; 32]) -> Self {
        Self { seed }
    }
}

/// Why an engine operation failed. Every variant means "drop, do not index".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineError {
    /// A bundle, slot or header did not parse or did not authenticate.
    Malformed,
    /// The slot is not addressed to the given identity or session.
    NotForMe,
    /// The payload does not fit a slot.
    TooBig,
    /// The stored session blob is corrupt.
    BadState,
}

/// The private half of one prekey generation, as the node stores it. It is
/// made from fresh randomness and cannot be computed again from the seed.
#[derive(Clone, zeroize::ZeroizeOnDrop)]
pub struct PrekeySecret {
    /// Opaque to the node: whatever the engine needs to open a first contact
    /// sealed to this generation.
    pub secret: Vec<u8>,
}

/// A prekey generation a device holds: its counter, its private half and the
/// hash of the signed bundle it was published under.
#[derive(Clone)]
pub struct HeldPrekey {
    pub pk_idx: u32,
    pub secret: PrekeySecret,
    /// [`Engine::bundle_hash`] of the published bundle. A first contact opens
    /// only under the bundle it was sealed to.
    pub bundle_hash: [u8; 32],
}

/// What the node reads from a verified bundle to apply the sender rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleInfo {
    /// The device's permanent identity key.
    pub ik: [u8; 32],
    /// SHA-256 of the raw ML-DSA-65 verification key, for the device pin.
    pub signing_key_hash: [u8; 32],
    /// The device's generation counter.
    pub pk_idx: u32,
    /// The last week in which a thread may be started with this bundle.
    pub exp: i64,
    /// The device's `inst`: 16 random bytes that change only when the device
    /// lost its sessions.
    pub inst: [u8; 16],
    /// The device's incarnation tag (a hash of `inst`), as sessions hold it.
    pub incarnation: [u8; 8],
    /// The hash of the signed payload: it names this exact bundle.
    pub hash: [u8; 32],
}

/// A session the initiator has begun.
#[derive(Debug, Clone)]
pub struct Begun {
    pub session: Vec<u8>,
    /// The receive tags to register for the peer's replies.
    pub recv_tags: Vec<(u32, [u8; 32])>,
}

/// What the node stores beside a session blob to rank and gate it. Both sides
/// of a session read the same `hs_ms` and `initiator_ik` from the
/// authenticated transcript, so both rank the sessions of a leg alike.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct SessionFacts {
    /// Whether this node opened the session.
    pub initiator: bool,
    /// The initiator's handshake time.
    pub hs_ms: i64,
    /// The initiator's identity key.
    pub initiator_ik: [u8; 32],
    /// The peer's incarnation tag when the session was made.
    pub peer_incarnation: [u8; 8],
}

/// One sealed slot.
#[derive(Debug, Clone)]
pub struct SealedSlot {
    /// Complete replacement receive window when changed, including skipped
    /// keys. Empty leaves the stored window untouched.
    pub recv_tags: Vec<(u32, [u8; 32])>,
    /// The slot's public detection tag.
    pub tag: [u8; 32],
    /// [`SLOT_LEN`] bytes.
    pub slot: Vec<u8>,
    pub session_after: Vec<u8>,
    /// Whether this slot carries the handshake. Only a session's first slot
    /// does, so a slot sealed later on the same session can never open unless
    /// the first one was received.
    pub first_contact: bool,
}

/// A first contact that opened.
#[derive(Debug, Clone)]
pub struct OpenedFirst {
    /// The generation that opened it.
    pub pk_idx: u32,
    /// The new session.
    pub session: Vec<u8>,
    /// The sender's identity key, bound into the transcript. The node must
    /// find it in a published bundle before it trusts who the sender is.
    pub ik_a: [u8; 32],
    /// The sender's handshake time.
    pub hs_ms: i64,
    /// The sender's incarnation tag at sealing time.
    pub sender_incarnation: [u8; 8],
    pub payload: [u8; SLOT_PAYLOAD],
    /// The receive tags to register for the sender's next records.
    pub next_recv_tags: Vec<(u32, [u8; 32])>,
}

/// A slot opened on an existing session.
#[derive(Debug, Clone)]
pub struct OpenedSlot {
    pub session_after: Vec<u8>,
    pub payload: [u8; SLOT_PAYLOAD],
    pub next_recv_tags: Vec<(u32, [u8; 32])>,
    /// Records known to exist on this session that have not arrived yet.
    pub pending: u32,
    /// Whether this record proves that the peer holds the session and has
    /// read one of this node's records on it: always on a session this node
    /// opened, and on a session the peer opened once its ratchet key differs
    /// from the opener's.
    pub peer_holds_session: bool,
}

/// The first-contact side of a pool scan for one identity: its identity key
/// and the prekey generations it holds, expanded once and kept ready.
pub trait FirstContactScan: Send + Sync {
    /// Try one slot as a first contact in `channel`, with each held generation
    /// whose counter is in `generations`, in that order. There is no cheaper
    /// test than opening: a check that worked without the post-quantum secret
    /// would work for an attacker too.
    fn open(
        &self,
        channel: &str,
        tag: &[u8; 32],
        slot: &[u8],
        generations: &[u32],
    ) -> Option<OpenedFirst>;
}

/// The crypto engine. Every method is pure with respect to the state passed
/// in.
pub trait Engine: Send + Sync {
    /// Make a prekey generation from 32 fresh random bytes.
    fn new_prekey(&self, id: &IdentitySecret, random: &[u8; 32], pk_idx: u32) -> PrekeySecret;

    /// The unsigned bundle of a device for one generation: public keys only.
    /// Call [`Engine::sign_bundle`] to bind these keys to the linked address.
    fn build_bundle(
        &self,
        id: &IdentitySecret,
        xid: &str,
        prekey: &PrekeySecret,
        pk_idx: u32,
        exp: i64,
        inst: &[u8; 16],
    ) -> Value;

    /// Set the linked address and sign with both its private key and the
    /// device's ML-DSA key. On failure leave the supplied bundle unchanged.
    fn sign_bundle(
        &self,
        id: &IdentitySecret,
        bundle: &mut Value,
        auth_privatekey: &str,
    ) -> Result<(), EngineError>;

    /// The common payload for both signatures. The bundle must carry `auth`.
    fn bundle_auth_payload(&self, bundle: &Value) -> Option<String>;

    /// Validate a peer's signed bundle: structure, usable keys and both signatures.
    fn verify_bundle(&self, bundle: &Value) -> bool;

    /// Parse bundle metadata without checking signatures. Only pin keys
    /// from a bundle already authenticated by [`Engine::verify_bundle`].
    fn bundle_info(&self, bundle: &Value) -> Option<BundleInfo>;

    /// The identity key of the device with this seed.
    fn identity_key(&self, id: &IdentitySecret) -> [u8; 32];

    /// The incarnation tag that belongs to an `inst`.
    fn incarnation_tag(&self, inst: &[u8; 16]) -> [u8; 8];

    /// Begin a session to the device that published `peer_bundle`, in the
    /// channel with address `channel`. `my_inst` is the `inst` of this
    /// device's own published bundle; `hs_ms` is this node's clock.
    fn begin_session(
        &self,
        id: &IdentitySecret,
        my_inst: &[u8; 16],
        peer_bundle: &Value,
        channel: &str,
        hs_ms: i64,
    ) -> Result<Begun, EngineError>;

    /// What to store beside a session.
    fn session_facts(&self, session: &[u8]) -> Result<SessionFacts, EngineError>;

    /// Seal `payload` into the next slot of a session, advancing it.
    fn seal_slot(&self, session: &[u8], payload: &[u8]) -> Result<SealedSlot, EngineError>;

    /// Prepare the first-contact side of a scan for one identity.
    fn first_contact_scan(
        &self,
        id: &IdentitySecret,
        prekeys: &[HeldPrekey],
    ) -> Box<dyn FirstContactScan>;

    /// Open the slot whose `tag` matched receive index `n` of a session.
    fn open_slot(
        &self,
        session: &[u8],
        n: u32,
        tag: &[u8; 32],
        slot: &[u8],
    ) -> Result<OpenedSlot, EngineError>;
}
