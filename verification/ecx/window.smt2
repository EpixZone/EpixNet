; ECX receive-window induction. Run  z3 -smt2 verification/ecx/window.smt2
; See triple.rs (Chain::{window,take}, Triple::{skip_to,receive}) and
; session.rs (open). Each unsat query refutes a counterexample for arbitrary
; inputs. There is no trace-length bound. Sat queries are witnesses.
;
; Scope and assumptions
;   One nonforking session and direction. A key ID is (symmetric epoch,
;   counter). Tags uniquely identify these IDs, and authentication binds the
;   header and payload. The next chain, if installed, is the immediate
;   successor. Its availability is arbitrary, without assuming progress.
;   A failure anywhere in the trial (including the classical ratchet, Braid,
;   authentication or the storage comparison) prevents atomic commit. We
;   check this specification, not the Rust, SQLite or cryptographic primitives.
;   This is the PQ window. It does not prove that both ratchets can open
;   every listed record. Dropped or expired records can prevent progress.
;   Mathematical integer guards model checked unsigned arithmetic. A counter
;   at its maximum may be an exhausted cursor, never a fresh message ID.
(set-logic ALL)
(define-fun U32 () Int 4294967295)
(define-fun U64 () Int 18446744073709551615)
(define-fun cap () Int 64)
(define-fun bigger ((a Int) (b Int)) Int (ite (> a b) a b))
(define-fun inside ((i Int) (len Int)) Bool (and (<= 0 i) (< i len)))
(define-fun advance ((v Int) (limit Int)) Int (ite (inside v limit) (+ v 1) (- 1)))
(define-fun window ((base Int) (i Int)) Bool
  (and (<= base i) (< i (ite (> (+ base cap) U32) U32 (+ base cap)))))
(declare-datatypes () ((ID (id (ep Int) (num Int)))))
(define-fun earlier ((x ID) (y ID)) Bool
  (or (< (ep x) (ep y)) (and (= (ep x) (ep y)) (< (num x) (num y)))))
(define-fun valid-id ((k ID)) Bool
  (and (inside (ep k) (- U64 1)) (inside (num k) U32)))

; Before a trial, [0,P) holds previous-epoch skips and [P,M) current ones.
; E,N are the receive cursor. A ghost records one arbitrary consumed ID K.
(declare-const E Int)
(declare-const N Int)
(declare-const M Int)
(declare-const P Int)
(declare-fun old (Int) ID)
(declare-const K ID)
(declare-const used Bool)
(define-fun shape ((e Int) (n Int) (m Int) (p Int)) Bool
  (and (inside e (- U64 1)) (<= 0 n U32) (<= 0 p m cap) (=> (= e 0) (= p 0))))
(define-fun placed ((e Int) (n Int) (p Int) (i Int) (k ID)) Bool
  (and (valid-id k) (= (ep k) (ite (< i p) (- e 1) e)) (earlier k (id e n))))
(define-fun old-ok ((i Int)) Bool
  (=> (inside i M) (and (placed E N P i (old i)) (=> used (not (= K (old i)))))))
(define-fun ordered ((i Int) (j Int)) Bool
  (=> (and (inside i M) (inside j M) (< i j)) (earlier (old i) (old j))))

; Wire epoch zero cannot be decremented. Braid also excludes U64 itself.
; A successful skipped-key lookup supplies H, or -1 for the fresh path.
; An input outside the active window cannot force a cursor jump.
(declare-const wire Int)
(declare-const num-in Int)
(declare-const previous Int)
(declare-const next-ready Bool)
(declare-const H Int)
(declare-const trial-ok Bool)
(define-fun target () ID (id (- wire 1) num-in))
(define-fun delayed () Bool (inside H M))
(define-fun switch () Bool (= (ep target) (advance E U64)))
(define-fun fresh () Bool
  (or (and (= (ep target) E) (window N num-in))
      (and switch next-ready (window 0 num-in)
           (<= N previous U32) (<= (- previous N) cap))))
(define-fun eligible () Bool
  (and (< 0 wire U64) (inside num-in U32)
       (or (and delayed (= (old H) target)) (and (= H (- 1)) fresh))))
(define-fun commit () Bool (and eligible trial-ok))
(define-fun forward () Bool (and commit (not delayed)))

; For fresh delivery, concatenate the old skips, the skipped tail of E,
; then the skipped prefix of the new epoch, if any. The implementation
; trims to 64 after each gap and removes stale epochs between the trims.
; 'cut' is the single equivalent prefix deletion, checked below.
(define-fun gap () Int (- (ite switch previous num-in) N))
(define-fun extra () Int (ite switch num-in 0))
(define-fun tail () Int (+ M gap))
(define-fun total () Int (+ tail extra))
(define-fun cut () Int (bigger (ite switch P 0) (- total cap)))
(define-fun trim1 () Int (bigger 0 (- tail cap)))
(define-fun expiry () Int (ite switch (bigger P trim1) trim1))
(define-fun trim2 () Int (bigger 0 (- total expiry cap)))

; Durable successor. Removing a delayed ID closes its hole in place.
; source(i) indexes the old list or an appended contiguous gap.
(define-fun E1 () Int (ite forward (ep target) E))
(define-fun N1 () Int (ite forward (advance num-in U32) N))
(define-fun M1 () Int (ite forward (- total cut) (ite commit (- M 1) M)))
(define-fun P1 () Int
  (ite forward (bigger 0 (- (ite switch tail P) cut))
       (ite (and commit (< H P)) (- P 1) P)))
(define-fun source ((i Int)) Int
  (ite forward (+ i cut) (ite (and commit (>= i H)) (+ i 1) i)))
(define-fun new ((i Int)) ID
  (let ((j (source i)))
    (ite (or (not forward) (< j M)) (old j)
         (ite (< j tail) (id E (+ N (- j M))) (id (+ E 1) (- j tail))))))

; I and J denote arbitrary positions in the successor, not samples or
; enumerated slots. We only need the pre-invariant at their possible old
; sources and at H. A universal old-list invariant implies these weaker
; premises. Proving placement and pairwise order for arbitrary I,J restores
; the universal invariant after each step.
(declare-const I Int)
(declare-const J Int)

; Base case before consuming the opener. An initiator receiving in the
; reverse direction also starts with this empty window.
(push)
(assert (and (= E 0) (= N 0) (= M 0) (= P 0) (not used)))
(assert (not (and (shape E N M P) (old-ok I) (ordered I J))))
(check-sat) ; expected: unsat
(pop)

(assert (shape E N M P))
(assert (=> used (and (valid-id K) (earlier K (id E N)))))
(assert (and (old-ok H) (old-ok (source I)) (old-ok (source J))))
(assert (and (ordered (source I) (source J))
             (ordered H (source I)) (ordered (source I) H)))

; The cursor never decreases. Count, epoch cutoff and the exact FIFO
; suffix agree with two successive trims. No kept ID can be duplicated.
(push)
(assert (not
  (and (shape E1 N1 M1 P1)
       (ite forward (earlier (id E N) (id E1 N1)) (= (id E N) (id E1 N1)))
       (=> forward (and (<= 0 gap cap) (<= 0 extra (- cap 1))
                        (= cut (+ expiry trim2)) (<= 0 cut tail)))
       (=> (inside I M1) (placed E1 N1 P1 I (new I)))
       (=> (and (inside I M1) (inside J M1) (< I J))
           (and (< (source I) (source J)) (earlier (new I) (new J)))))))
(check-sat) ; expected: unsat
(pop)

; Replay induction. Newly consumed and previously consumed IDs are below
; the successor cursor and absent from its skip list. Such an ID cannot
; match either branch of eligible, even for an authentic delayed packet.
; Because K is arbitrary this covers every earlier consumption, not only
; the most recent. The same argument covers already expired older IDs.
(push)
(assert (not
  (and (=> used (and (not (and eligible (= target K)))
                     (earlier K (id E1 N1))
                     (=> (inside I M1) (not (= (new I) K)))))
       (=> commit (and (valid-id target) (earlier target (id E1 N1))
                       (=> (inside I M1) (not (= (new I) target))))))))
(check-sat) ; expected: unsat
(pop)

; A rejected trial is observationally unchanged, including every skip.
; A delayed success consumes exactly the indicated position, never its
; neighbours or a chain step.
(push)
(assert (not
  (and (=> (or (not eligible) (not trial-ok))
           (and (= E1 E) (= N1 N) (= M1 M) (= P1 P) (= (new I) (old I))))
       (=> (and commit delayed)
           (and (= E1 E) (= N1 N) (= M1 (- M 1))
                (=> (inside I M1) (= (new I) (old (ite (< I H) I (+ I 1))))))))))
(check-sat) ; expected: unsat
(pop)

; Counter boundaries. The saturating exclusive upper bound never advertises
; a key whose checked increment would fail. A next-epoch jump requires an
; installed successor, no underflow in the previous count and at most 64
; missing keys. Wire epochs 0 and U64 are both rejected.
(push)
(assert (not
  (and (= (window N num-in) (and (inside num-in U32) (<= 0 (- num-in N) 63)))
       (=> (<= 0 I U32) (ite (= I U32) (= (advance I U32) (- 1))
                             (< I (advance I U32) (+ U32 1))))
       (=> (<= 0 J U64) (ite (= J U64) (= (advance J U64) (- 1))
                             (< J (advance J U64) (+ U64 1))))
       (=> forward (and (= N1 (+ num-in 1)) (<= N1 U32)
                        (<= E E1 (+ E 1)) (< (+ E1 1) U64)))
       (=> (and forward switch) (and next-ready (<= N previous (+ N cap))))
       (=> (or (<= wire 0) (>= wire U64) (>= num-in U32)) (not commit)))))
(check-sat) ; expected: unsat
(pop)

; Non-vacuity. Crossing a full 64-key old gap plus 63 new skips leaves
; exactly one old ID followed by the entire new prefix.
(push)
(assert (and (= E 1) (= N 100) (= M 0) (= P 0) (= H (- 1))
             (= previous 164) (= wire 3) (= num-in 63) commit
             (= M1 64) (= P1 1) (= N1 64) (= (new 0) (id 1 163))
             (= (new 1) (id 2 0)) (= (new 63) (id 2 62))))
(check-sat) ; expected: sat
(pop)

; A late previous-epoch packet consumes its own entry even if a current
; skip has the same counter. Another consumed ID stays retired.
(push)
(assert (and (= E 1) (= N 4) (= M 2) (= P 1) (= H 0)
             (= (old 0) (id 0 2)) (= (old 1) (id 1 2))
             (= wire 1) (= num-in 2) used (= K (id 1 0)) commit
             (= P1 0) (= M1 1) (= (new 0) (id 1 2))))
(check-sat) ; expected: sat
(pop)

; A trial that could move the cursor and prune skips fails authentication.
(push)
(assert (and (= E 1) (= N 1) (= M 1) (= P 1) (= (old 0) (id 0 0))
             (= wire 3) (= previous 3) (= num-in 2) (= H (- 1))
             eligible (not trial-ok) (= E1 1) (= M1 1) (= (new 0) (id 0 0))))
(check-sat) ; expected: sat
(pop)

; Last usable wire epoch and last consumable counter. The exhausted
; current chain then advertises no further fresh IDs.
(push)
(assert (and (= wire (- U64 1)) (= E (- U64 2)) (= N (- U32 1))
             (= num-in N) (= H (- 1)) (= M 0) (= P 0) commit (= N1 U32)))
(check-sat) ; expected: sat
(pop)
(exit)
