# ECX v5 protocol verification

This directory checks the [ECX specification](../../docs/channel-crypto-spec.md).
The [review](../../docs/channel-crypto-review.md) describes the correspondence to
the implementation, scope and unresolved questions. These models are written
by hand. They do not execute Rust.

## Reproduce

On Ubuntu 24.04 with Python 3, curl, a C toolchain, OCaml and Z3 installed,
run the same command as the ECX job in [CI](../../.github/workflows/ci.yml).

```sh
bash verification/ecx/verify.sh
```

The script verifies the SHA-256 digest of the [ProVerif 2.05
source](https://opam.ocaml.org/packages/proverif/proverif.2.05/) before
building its command-line tools in a temporary directory. The models run
locally. If ProVerif 2.05 and Z3 are already on PATH the following command
needs no network or compiler.

```sh
python3 -I verification/ecx/check.py
```

The runner checks the model inventory and result count, kinds and verdicts.
An inconclusive result, missing witness, solver error or timeout fails the
run. To inspect one model, run these commands from this directory.

```sh
proverif -lib primitives.pvl record.pv
z3 -smt2 window.smt2
```

## Reading the results

[ProVerif](https://bblanche.gitlabpages.inria.fr/proverif/) prints the
negation of a reachability query. A true secrecy result means the modeled
observer cannot derive that term. A false result is required for each
designated witness, including honest receipt and the deliberately exposed
exchange. Correspondence is non-injective. It checks origin and agreement,
allowing delivery of a genuine item more than once. Replay rejection has
separate state obligations.

| ProVerif model | Obligations | Witnesses | What is checked |
|---|---:|---:|---|
| [opener](opener.pv) | 3 | 1 | Body secrecy, selection of a published signed bundle, agreement on channel, generation, transcript, session secret and encrypted body |
| [harvest](harvest.pv) | 4 | 2 | Secrecy of the body and a header field after disclosure of either classical or KEM secrets. Losing both exposes both fields |
| [record](record.pv) | 2 | 2 | Established message secrecy and origin with either message-key input exposed, even given the header key |
| [braid-auth](braid-auth.pv) | 3 | 1 | Offer origin, contribution and key agreement at confirmation, and secrecy of the confirmed output |
| [recovery](recovery.pv) | 3 | 1 | A prior erased message and a later fresh message and header stay secret. The in-flight exchange is readable |

The [shared primitives](primitives.pvl) model typed DH with the DH equality,
KEM correctness, ideal authenticated encryption, signatures, hashes and
domain-separated KDF outputs. ProVerif uses its default type-erasure behavior.
The two opening roles run with unbounded replication for two fixed enrolled
identities and fresh prekey generations. The established slot and Braid
roles also replicate. The two disclosure models are finite, output-only
experiments. All network inputs in the other models are public.

[Z3](https://microsoft.github.io/z3guide/) checks the negation of each safety
obligation over arbitrary state variables. The `unsat` results discharge
these obligations. The `sat` cases witness allowed behavior or deliberately
weakened guards. Each file marks the expected answer at the query. A group
of assertions under a single query counts as one obligation.

| SMT model | Obligations | Witnesses | Scope |
|---|---:|---:|---|
| [Braid](braid.smt2) | 5 | 4 | Inductive phase, epoch and output agreement with arbitrarily delayed authentic components |
| [Window](window.smt2) | 5 | 4 | Inductive PQ receive cursor, ordering, retirement, replay exclusion and integer limits |
| [Publication](publication.smt2) | 3 | 4 | Inductive per-direction commit and publication of a single ciphertext per key position |
| [Reply budget](control-budget.smt2) | 2 | 5 | Conservation of pending and in-flight credits across concurrent honest traffic |
| [Reply policy](control-policy.smt2) | 4 | 6 | Guards for staging, retries, expiry, control dispatch and absence of read-status effects |

## Checking the link to Rust

```sh
cargo test --locked -p epix-pairwise-engine -p epix-envelope -p epix-channel -p epix-plugins --tests --no-fail-fast
cargo test --locked --release -p epix-pairwise-engine --test kemeleon_props -- --ignored --test-threads=1 --nocapture
```

Changes to ordering, bounds, labels, authenticated data, retry eligibility
or disclosure assumptions need review in both representations. A green
solver result by itself cannot detect a change confined to the Rust source.
