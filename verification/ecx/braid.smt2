; Unbounded induction for the ECX single-chunk Braid state machine.
; Run from the repository root with  z3 -smt2 verification/ecx/braid.smt2
; Check each answer against the comment on the check-sat line. Each unsat
; query searches for a counterexample with free variables, not a bounded
; execution. The sat queries are positive witnesses for the proof premises.
;
; Abstraction and trusted assumptions
;   crates/epix-pairwise-engine/src/tests/braid_model.rs supplies the stage
;   and message names. See also src/braid.rs and docs/channel-crypto-spec.md
;   section 4.2. Two honest endpoints share one session, take atomic steps,
;   and never roll back or fork committed state. True is the first offerer.
;   Epochs are positive mathematical integers. Concrete counters must stop
;   before wrapping. This file does not verify that implementation detail.
;   Only authentic components can be delivered. For each epoch each honest
;   role contributes one immutable choice. KEM correctness, validation and
;   authentication allow the same matched offer and coins to be represented
;   by the same symbolic key ID. Retransmissions reuse those components.
;   We prove agreement on output IDs and order, not equality of independently
;   implemented byte strings, entropy, secrecy, or post-compromise security.
;   Drops, arbitrary delay, duplicates, and no traffic are permitted. A
;   failed trial or a crash without a commit leaves both states unchanged.
;   The proof concerns the Braid layer only. The outer EC/PQ key windows,
;   database, transport, expiry and control scheduling can prevent delivery.
;
; Proof plan
;   The pair invariant characterizes the staircase of milestones, including
;   the boundary where one peer waits for the other to see an acknowledgement.
;   For an arbitrary watched epoch, a ghost register records what each side
;   actually emitted there. Its update depends on the event, not on the
;   invariant. Since the watch is universally arbitrary in each safety query,
;   the result holds for all positions of both output histories.
;   The network is over-approximated by may-arrive. We prove every actual
;   send adds its frame to this set, and every step preserves membership of
;   every previously possible frame. Thus no finite sent bitmap is needed.
;   All receive obligations hold for the whole over-approximation. Swapping
;   the peers covers events at the other endpoint.
(set-logic ALL)

(declare-datatypes () ((Stage Ready HeaderSent HaveFirst VectorSent
                              Waiting HaveHeader FirstSent HaveVector LastSent)))
(declare-datatypes () ((Part Empty Header First Vector Last)))
(declare-datatypes () ((Wire (wire (we Int) (part Part)))))
(declare-datatypes () ((KeyID NoKey (kem (index Int) (offerer Bool) (encapsulator Bool)))))
(declare-datatypes () ((Peer (peer (epoch Int) (stage Stage)
                                  (issued Int) (observed KeyID)))))
(declare-const watch Int)
(assert (> watch 0))

(define-fun owner ((e Int)) Bool (= (mod e 2) 1))
(define-fun ideal ((e Int)) KeyID (kem e (owner e) (not (owner e))))
(define-fun offers ((s Stage)) Bool
  (or (= s Ready) (= s HeaderSent) (= s HaveFirst) (= s VectorSent)))
(define-fun early-output ((s Stage)) Bool
  (or (= s FirstSent) (= s HaveVector) (= s LastSent)))
(define-fun rank ((p Peer)) Int
  (let ((s (stage p)))
    (+ (* 5 (epoch p))
       (ite (or (= s Ready) (= s Waiting)) 0
       (ite (or (= s HeaderSent) (= s HaveHeader)) 1
       (ite (or (= s HaveFirst) (= s FirstSent)) 2
       (ite (or (= s VectorSent) (= s HaveVector)) 3 4)))))))

; One local commit, with separately maintained output count and watched ID.
(define-fun move ((p Peer) (e Int) (s Stage) (k KeyID)) Peer
  (peer e s (+ (issued p) (ite (= k NoKey) 0 1))
        (ite (and (not (= k NoKey)) (= (index k) watch)) k (observed p))))

; Local::send. The Ct1 sender produces one key upon first committing Ct1.
; The wire tag refers to the epoch BEFORE the local transition.
(define-fun outgoing ((p Peer)) Wire
  (let ((s (stage p)))
    (wire (epoch p)
      (ite (or (= s Ready) (= s HeaderSent)) Header
      (ite (or (= s HaveFirst) (= s VectorSent)) Vector
      (ite (= s Waiting) Empty
      (ite (or (= s HaveHeader) (= s FirstSent)) First Last)))))))
(define-fun send-key ((a Bool) (p Peer)) KeyID
  (ite (= (stage p) HaveHeader) (kem (epoch p) (not a) a) NoKey))
(define-fun send ((a Bool) (p Peer)) Peer
  (let ((s (stage p)))
    (move p (epoch p)
          (ite (= s Ready) HeaderSent
          (ite (= s HaveFirst) VectorSent
          (ite (= s HaveHeader) FirstSent
          (ite (= s HaveVector) LastSent s))))
          (send-key a p))))

; Local::receive. Unmatched cases have no committed effect. For a valid
; history we separately check that delivery fits the implementation's
; accepted classes, so an impossible future message cannot mask a dead end.
(define-fun same ((p Peer) (w Wire) (s Stage) (k Part)) Bool
  (and (= (epoch p) (we w)) (= (stage p) s) (= (part w) k)))
(define-fun ack ((p Peer) (w Wire)) Bool
  (and (= (stage p) LastSent) (= (we w) (+ 1 (epoch p))) (= (part w) Empty)))
(define-fun receive-key ((a Bool) (p Peer) (w Wire)) KeyID
  (ite (same p w VectorSent Last) (kem (we w) a (not a)) NoKey))
(define-fun receive ((a Bool) (p Peer) (w Wire)) Peer
  (let ((e (epoch p)))
    (ite (same p w Waiting Header) (move p e HaveHeader NoKey)
    (ite (same p w HeaderSent First) (move p e HaveFirst NoKey)
    (ite (same p w FirstSent Vector) (move p e HaveVector NoKey)
    (ite (same p w VectorSent Last) (move p (+ e 1) Waiting (receive-key a p w))
    (ite (ack p w) (move p (+ e 1) Ready NoKey) p)))))))

; Network abstraction. For old epochs conservatively allow any component
; in the right direction. An Empty in a current listening role is allowed
; even if it was never sent. This makes the receive proof stronger.
(define-fun sender-of ((w Wire)) Bool
  (ite (or (= (part w) Header) (= (part w) Vector))
       (owner (we w)) (not (owner (we w)))))
(define-fun may-arrive ((a Bool) (p Peer) (w Wire)) Bool
  (and (> (we w) 0) (= (sender-of w) a)
       (or (< (we w) (epoch p))
           (and (= (we w) (epoch p))
                (let ((s (stage p)) (k (part w)))
                  (or (= k Empty)
                      (and (= k Header) (not (= s Ready)))
                      (and (= k Vector) (= s VectorSent))
                      (and (= k First) (early-output s))
                      (and (= k Last) (= s LastSent))))))))
(define-fun accepted ((p Peer) (w Wire)) Bool
  (or (< (we w) (epoch p)) (ack p w)
      (and (= (we w) (epoch p))
           (let ((s (stage p)) (k (part w)))
             (or (and (= k Empty) (offers s))
                 (and (= k Header) (not (offers s)))
                 (and (= k First) (offers s) (not (= s Ready)))
                 (and (= k Vector) (early-output s))
                 (and (= k Last) (= s VectorSent)))))))

; Inductive strengthening. A stage with a sent flag maps to a distinct
; constructor, so a repeated send cannot accidentally count as fresh.
(define-fun local-ok ((a Bool) (p Peer)) Bool
  (and (> (epoch p) 0)
       (= (offers (stage p)) (= a (owner (epoch p))))
       (= (issued p) (ite (early-output (stage p)) (epoch p) (- (epoch p) 1)))
       (= (observed p) (ite (<= watch (issued p)) (ideal watch) NoKey))))
(define-fun same-epoch ((s Stage) (t Stage)) Bool
  (or (and (= s Ready) (= t Waiting))
      (and (= s HeaderSent) (or (= t Waiting) (= t HaveHeader) (= t FirstSent)))
      (and (= s HaveFirst) (= t FirstSent))
      (and (= s VectorSent) (or (= t FirstSent) (= t HaveVector) (= t LastSent)))))
(define-fun ahead ((p Peer) (q Peer)) Bool
  (and (= (epoch p) (+ 1 (epoch q)))
       (= (stage p) Waiting) (= (stage q) LastSent)))
(define-fun inv ((a Bool) (x Peer) (y Peer)) Bool
  (and (local-ok a x) (local-ok (not a) y)
       (or (ahead x y) (ahead y x)
           (and (= (epoch x) (epoch y))
                (or (same-epoch (stage x) (stage y))
                    (same-epoch (stage y) (stage x)))))))

; Safety statements. An emit event must output exactly the NEXT ID.
; A key ID is indexed by epoch, offerer and coins contributor. The two
; roles calculate it separately in send-key and receive-key above.
(define-fun close ((i Int) (j Int)) Bool (and (<= (- i j) 1) (<= (- j i) 1)))
(define-fun agree ((x Peer) (y Peer)) Bool
  (and (close (epoch x) (epoch y)) (close (issued x) (issued y))
       (=> (and (<= watch (issued x)) (<= watch (issued y)))
           (and (not (= (observed x) NoKey)) (= (observed x) (observed y))))))
(define-fun step-ok ((x Peer) (z Peer) (k KeyID)) Bool
  (and (or (= x z) (< (rank x) (rank z)))
       (<= (epoch x) (epoch z)) (<= (epoch z) (+ 1 (epoch x)))
       (ite (= k NoKey)
            (= (issued z) (issued x))
            (and (= (issued z) (+ 1 (issued x))) (= k (ideal (issued z)))))
       (=> (<= watch (issued x)) (= (observed z) (observed x)))))

; A, X and Y are arbitrary. W is an arriving frame, OLD an independent
; delayed one retained by the network while X performs the next step.
(declare-const A Bool)
(declare-const X Peer)
(declare-const Y Peer)
(declare-const W Wire)
(declare-const OLD Wire)
(define-fun X0 () Peer (peer 1 Ready 0 NoKey))
(define-fun Y0 () Peer (peer 1 Waiting 0 NoKey))
(define-fun XS () Peer (send A X))
(define-fun XR () Peer (receive A X W))
(define-fun keep-old ((z Peer)) Bool
  (=> (may-arrive A X OLD) (may-arrive A z OLD)))

; 1. Base case for every positive watch. The second query demonstrates
; that a real initial pair and its first send satisfy these premises.
(push)
(assert (not (inv true X0 Y0)))
(check-sat) ; expected: unsat
(pop)
(push)
(assert (and (= watch 1) (inv true X0 Y0)
             (may-arrive true (send true X0) (outgoing X0))))
(check-sat) ; expected: sat
(pop)

; All following checks are from an arbitrary inductive state.
(assert (inv A X Y))

; 2. Endpoint symmetry and consequences of the invariant. This also shows
; that any key already emitted by both roles has the same watched identity.
(push)
(assert (not (and (inv (not A) Y X) (agree X Y))))
(check-sat) ; expected: unsat
(pop)

; 3. Closure under a local send, independent of whether it is delivered.
; The carrier uses the preceding output, already produced by both peers.
(push)
(assert (not (and (inv A XS Y) (step-ok X XS (send-key A X))
                  (may-arrive A XS (outgoing X)) (keep-old XS)
                  (<= (- (we (outgoing X)) 1) (issued X))
                  (<= (- (we (outgoing X)) 1) (issued Y)))))
(check-sat) ; expected: unsat
(pop)

; 4. Closure under any delayed or repeated authentic delivery. Delivery
; cannot roll back state, consume a second output for the same epoch, or
; make any frame sent earlier by this endpoint disappear from the model.
(push)
(assert (may-arrive (not A) Y W))
(assert (not (and (accepted X W) (inv A XR Y)
                  (step-ok X XR (receive-key A X W)) (keep-old XR)
                  (<= (- (we W) 1) (issued X))
                  (=> (< (we W) (epoch X)) (= XR X))
                  (= (receive A XR W) XR)
                  (=> (not (= (receive-key A X W) NoKey))
                      (<= (issued XR) (issued Y))))))
(check-sat) ; expected: unsat
(pop)

; 5. Conditional progress. Deliver X's next fresh send immediately, then
; deliver Y's next fresh send immediately. A can be either endpoint. These
; four atomic steps must strictly increase the sum of local ranks. Other
; permitted events never reduce it (queries 3 and 4). Since that sum is
; bounded when either issued count is bounded (query 2 and local-ok),
; infinitely many such rounds imply unbounded output progress at both ends.
; This is a sufficient delivery condition, not a fairness assumption about
; the actual transport or a guarantee that an automatic reply will arrive.
(define-fun YA () Peer (receive (not A) Y (outgoing X)))
(define-fun YS () Peer (send (not A) YA))
(define-fun XA () Peer (receive A XS (outgoing YA)))
(push)
(assert (not (and (accepted Y (outgoing X)) (accepted XS (outgoing YA))
                  (inv A XA YS)
                  (> (+ (rank XA) (rank YS)) (+ (rank X) (rank Y))))))
(check-sat) ; expected: unsat
(pop)

; 6. Non-vacuity witnesses. Follow five actual fresh deliveries from the
; initial pair through the first output and the change of roles. The sender
; transitions and wire values in each let use the same pre-send local state.
(push)
(assert (and (= A true) (= X X0) (= Y Y0) (= watch 1)))
(assert
  (let ((p1 (send true X)) (q1 (receive false Y (outgoing X))))
  (let ((q2 (send false q1)) (p2 (receive true p1 (outgoing q1))))
  (let ((p3 (send true p2)) (q3 (receive false q2 (outgoing p2))))
  (let ((q4 (send false q3)) (p4 (receive true p3 (outgoing q3))))
  (let ((p5 (send true p4)) (q5 (receive false q4 (outgoing p4))))
    (and (= (stage p1) HeaderSent) (= (observed q2) (ideal 1))
         (= (observed p3) NoKey) (= (observed p4) (ideal 1))
         (= p5 (peer 2 Waiting 1 (ideal 1))) (= q5 (peer 2 Ready 1 (ideal 1)))
         (inv true p5 q5))))))))
(check-sat) ; expected: sat
(pop)

; The following are satisfiable inductive premises, not long unrolled
; traces. Exercise a large even epoch's early output and a delayed old
; frame retained across that send.
(push)
(assert (and A (> watch 1000000000000) (= watch (epoch X))
             (= (stage X) HaveHeader) (= (stage Y) HeaderSent)
             (= (observed X) NoKey) (= (observed XS) (ideal watch))
             (= OLD (wire 1 Header)) (may-arrive A X OLD) (may-arrive A XS OLD)
             (= (receive (not A) Y OLD) Y)))
(check-sat) ; expected: sat
(pop)

; The other role emits on Last, then a fresh Empty closes the skewed
; boundary. Replaying the previous Last cannot create another output.
(push)
(assert (and (not A) (> watch 1000000000000) (= watch (epoch X))
             (= (stage X) VectorSent) (= (stage Y) LastSent)
             (= W (wire watch Last)) (may-arrive (not A) Y W)
             (= (observed X) NoKey) (= (observed XR) (observed Y))
             (= (observed XR) (ideal watch)) (ahead XR Y)
             (= (receive A XR W) XR)
             (= (stage (receive (not A) Y (outgoing XR))) Ready)))
(check-sat) ; expected: sat
(pop)
(exit)
