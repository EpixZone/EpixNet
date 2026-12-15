# ECX v5 cryptographic review

This is an internal engineering review of [PR #847](https://github.com/EpixZone/EpixNet/pull/847),
starting at commit `29859205` and including the changes described below.
It covers the new ECX v5 transport for one pair of devices, including a
sent-copy leg. A group send creates multiple such legs. It does not establish
security for a group protocol or equivalence to Signal.

**Release assessment.** Keep this profile in review. The symbolic secrecy
and authentication properties and the state invariants below hold under
the stated assumptions. We have no end-to-end refinement proof from the
models to the shipped binaries, independent cryptanalysis of the custom
encoding and hybrid construction, or physical-device side-channel results.

## Findings addressed in this change

| Finding | Change | Evidence |
|---|---|---|
| The Mail worker checked proof and size limits that the shared control preparation API did not fully enforce. A retry could still match a different allowed bucket. | Use one pool check for preparation and retry. Require a bound class-2 pool, the current smallest fitting bucket up to 20 KiB, at most 20 proof-of-work bits and no RLN charge. Reject a capacity escalation or an age outside 0 to just under 24 hours. | [Envelope checks](../crates/epix-envelope/src/multislot.rs), [worker tests](../crates/epix-plugins/src/channel/ratchet_control.rs), [policy model](../verification/ecx/control-policy.smt2) |
| The model assumes a coherent session. Deserialization alone did not enforce those relationships, and serialization had an empty-state fallback. | Validate the role, opener, component lengths, current and staged epochs, and skipped-key bounds, count and order on load and save. Return failure on serialization error. | [Session checks](../crates/epix-pairwise-engine/src/session.rs), [restored-state regression](../crates/epix-pairwise-engine/src/tests/triple.rs) |
| Some temporary keys were cleared only on success, and key-expansion buffers and decrypted slot copies outlived their use. | Use scope-bound wiping for those temporaries, including early returns. | [Key handling](../crates/epix-pairwise-engine/src/session.rs). This is best effort and cannot wipe all compiler, allocator or library copies. |
| A rollback test rejected duplicate legs before reaching its intended SQL failure. | Retain a separate validation test and inject a failure after the second valid insert. Reopen real files around commit and recovery boundaries in both storage modes. | [Batch test](../crates/epix-channel/src/db.rs), [persistence tests](../crates/epix-channel/tests/indexer/persistence.rs) |
| A quiet-period limit of ten messages was too broad when several sessions or outstanding exchanges overlap. | Specify the bound per eligible accepted mail delivery and account for queued and in-flight credits. | [Budget proof](../verification/ecx/control-budget.smt2), [operator guidance](channels.md#automatic-ratchet-replies) |

These changes preserve the v5 wire layout, KDF labels, handshake version and
existing storage setting. They do not introduce a fallback to v4. An
inconsistent session now fails closed. Recovering a lost or rolled-back
session requires a fresh incarnation and new keys.

## Threat model and evidence

The [reproduction guide](../verification/ecx/README.md) lists the individual
queries, expected verdicts and commands. The suite checks 15 ProVerif
properties and 19 Z3 obligations. Its 30 reachability and negative controls
include a readable in-flight epoch, both opening secrets disclosed, successful
honest delivery, valid rotations and permitted retry states. These are
separate lemmas. No single model covers all simultaneous compromises,
concurrency, serialization, network behavior and device lifecycle events.

### Enrolment and first contact

The [bundle verifier](../crates/epix-pairwise-engine/src/bundle.rs) requires
the signed v5 field set, canonical signature, valid public keys and the v3
signature domain. The directory supplies the binding of the signing key to
a currently authorized device. The opening model fixes two honest identities
and a trusted verification key. It permits arbitrary public-channel input,
concurrent generations, substitution, delay and replay. It checks selection
of an issued bundle and that an accepted opener has a matching send on the
same channel, bundle, transcript, root secret and encrypted body.

The signed tuple models the version, recipient, three public keys and a
fresh generation identifier. The verification key is fixed separately.
The model abstracts expiry, incarnation and address checks. It uses the
sender's DH public key in place of the Elligator2 representative and exposes
the assembled KEM ciphertext. It assumes collision-free transcripts, valid
group elements and signatures, and correct directory authentication. It
does not prove uniqueness of JSON encodings, the chain's finality, name
resolution, or the anonymity of the opening tag.

Separate output-only experiments publish the ciphertext and transcript
digest and later disclose either all classical private inputs or the KEM
private key. In the model the body and a secret header field remain
unavailable in either case. The experiment publishes the sender's identity
and ratchet public keys, so it makes no claim about hiding the sender.
Disclosing both sets of private inputs makes both fields readable.
The absence of single-use prekeys matters. Compromise of the retained
recipient generation and identity keys can expose recorded openers from
that generation. The replay ledger prevents another acceptance of a
consumed opener. It does not shorten that period of exposure.

### Established records and Braid

The [key schedule](channel-crypto-spec.md#41-initialization-and-message-keys)
expands separate EC, Braid-authenticator and symmetric PQ state from the
opening secret. Each message derives a fresh key from the two message-key
inputs. The encrypted header and full tag are authenticated by the payload.
The payload binds the encrypted body through its digest. In the established
slot model, disclosing the header key and either message-key input still
protects the body and the link from an accepted header and body to a prior
send. A peer that holds the pairwise keys is outside this origin claim.

The [Braid authentication model](../verification/ecx/braid-auth.pv) checks
an epoch under an uncompromised authenticator. Its first part depends on
the committed public key header and fresh coins. The full key is checked
against that commitment. Successful confirmation agrees on the public key,
both ciphertext components and the output. The model assumes valid
encapsulation and ideal matching decapsulation. Real ML-KEM returns an
implicit-rejection secret for an invalid ciphertext. The implementation
checks the final MAC before accepting that output. The early Ct1 output
alone does not establish peer receipt.

The state proof covers arbitrary finite histories of authentic Braid
components with delay, repetition and loss. The parties agree on any
output index both have reached, never double-count one and differ by at
most one. Progress requires delivery of fresh traffic in both directions.
A bounded Rust model separately cross-checks actual cryptographic transitions
over four epochs, including the restore checks. The unbounded proof assumes
consistent KEM outputs for matching components. It cannot establish the
security of a concrete KEM or MAC.

### Compromise, replay and persistence

The recovery experiment gives a passive observer the old root, a consumed
chain's successor, the first offerer's live private key and the classical
message keys. It also releases the later chain successors. The prior erased
message remains secret. The observer recovers the in-progress exchange.
After an honest exchange with two fresh contributions, the observer cannot
derive the new test payload or header field. The [Rust snapshot
test](../crates/epix-pairwise-engine/src/tests/triple.rs) additionally checks
that the copied routing state no longer predicts the live tag. Recovery
needs fresh randomness, erasure and actual two-way progress on every leg.
An ongoing compromise, active impersonation, retained skipped keys, readable
local history or a restored disk image changes those premises.

The receive proof tracks an arbitrary key position through all steps of a
single nonforking PQ receive direction. It checks strict ordering, previous
epoch expiry, a combined 64-key bound, checked counters, rejection without
commit and exclusion of consumed IDs. It assumes unique tag-to-key matching.
The classical cache is tested alongside it in Rust, including 64 old and
63 new skips at one transition. A whole missing window can stall a session.

The publication proof assumes serialized durable transactions, a comparison
against the staged session, no device fork and no release of speculative
ciphertext. Under those conditions only one encrypted slot can become
visible for a given direction and key position. A retry can change outer
proofs and signatures while preserving the encrypted bytes. This does not
assert that two local trials never compute under the same keys. The
[persistence tests](../crates/epix-channel/tests/indexer/persistence.rs)
exercise late transaction failure, interrupted opener claims, duplicate
delivery, control state and exact retry after reopening. They do not
simulate torn storage, physical power loss or adversarial backup restore.

### Automatic traffic and local privacy

A first contact from an ordinary stranger cannot request an automatic
response. Participation is specific to the pairwise session. Linked copies
require distinct active devices for the same verified name. The policy
model assumes correct signatures, finality, revocation information, local
settings and identity snapshots. The worker rechecks the selected route
before commit. A later revocation cannot undo a prior publication.

An honest control spends one credit. Loss, expiry, coalescing and duplicate
delivery cannot increase the total outstanding credit. Starting empty, each
eligible mail delivery adds at most ten credits across both endpoints.
The bound concerns unique automatic records, excluding network retries,
malicious peers and subsequent mail. Processing time can reveal activity.
There is no human read-status field in a control.

## Open review items

- **Concrete cryptography.** The symbolic model uses ideal KDFs, MACs, DH,
  KEM, hashes and AEAD. It gives no computational reduction for this exact
  composition. The [NIST vector and cross-library tests](../crates/epix-pairwise-engine/tests/pq_kat.rs)
  and [Braid comparison](../crates/epix-pairwise-engine/src/tests/braid.rs)
  support implementation consistency. They do not constitute FIPS certification.
- **Traffic and timing.** Distribution checks on [Kemeleon](../crates/epix-pairwise-engine/tests/kemeleon_props.rs)
  and tests of Elligator2 do not prove indistinguishability, constant-time
  execution, unlinkability or transport anonymity. Pool activity, device
  counts, sizes and timings remain observable. Review the custom encodings,
  rejection sampling and native backends independently on each target.
- **Storage.** Private-index encryption is optional and defaults off.
  It protects selected stored values, leaves lookup tags and metadata
  visible and cannot supply rollback resistance. A device or backup with
  the decryption key is outside this protection. A check on session shape
  does not authenticate an entire database.
- **Identity and endpoints.** secp256k1 signatures remain classical. No
  post-quantum active identity guarantee follows from ML-KEM. These checks
  do not establish deniability, defend a compromised page or endpoint,
  verify group membership changes, or measure phone resource costs.

The comparison points are [Signal's Double and Triple Ratchet specification](https://signal.org/docs/specifications/doubleratchet/),
[ML-KEM Braid](https://signal.org/docs/specifications/mlkembraid/),
[PQXDH](https://signal.org/docs/specifications/pqxdh/) and
[FIPS 203](https://csrc.nist.gov/pubs/fips/203/final). ECX uses its own
handshake, routing chain, encrypted header, framing and storage protocol.
These proofs apply only to the abstractions in this repository.
