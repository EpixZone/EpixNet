; Run with z3 control-budget.smt2. A check for a counterexample should be
; unsat. The sat cases exercise real transitions or deliberately weakened rules.
;
; Abstraction of epix-channel/src/control.rs (sent, received, commit_*) and
; epix-envelope/src/multislot.rs (prepare_control, control_remaining).
; q is the queue on the session selected for this step. other is the sum of all
; other pending budgets, including the reverse direction. transit is the sum of
; the remaining bytes on controls still deliverable once, not a packet count.
; Atomic authenticated commits, exact-session CAS and durable replay exclusion
; are assumed. A retry is the same committed ciphertext, not a new send.
; Assumes both endpoints implement the decrement rule. A peer creating fresh
; authenticated controls, or rollback of replay state, is outside this bound.
(set-logic QF_LIA)
(define-fun cap () Int 10)
(declare-const q Int)
(declare-const other Int)
(declare-const transit Int)
(declare-const wire Int)
(declare-const live Bool)     ; unexpired existing due_ms, else replace
(declare-const eligible Bool)
(declare-const event Int)
(define-fun send () Bool (= event 0))
(define-fun receive () Bool (= event 1))
(define-fun loss () Bool (= event 2))
(define-fun cancel () Bool (= event 3)) ; ordinary send, deletion, expiry
(define-fun idle () Bool (= event 4))   ; retry, replay, no state change
(define-fun mail () Bool (= event 5))   ; accepted user mail or sent copy
(assert (and (<= 0 event) (<= event 5) (<= 0 q) (<= q cap)
             (>= transit 0) (>= other 0)))
(assert (=> send (and eligible (> q 0))))
(assert (=> (or receive loss) (and (<= 0 wire) (< wire cap) (<= wire transit))))

; A zero-hop delivery does not clear an existing independent obligation.
(define-fun merge ((n Int)) Int
  (ite (or (not eligible) (= n 0)) q (ite (and live (> q n)) q n)))
(define-fun q-next () Int
  (ite (or send cancel) 0 (ite mail (merge cap) (ite receive (merge wire) q))))
(define-fun outgoing () Int (- q 1))
(define-fun transit-next () Int
  (ite send (+ transit outgoing) (ite (or receive loss) (- transit wire) transit)))
(define-fun potential () Int (+ q other transit))
(define-fun next () Int (+ q-next other transit-next))
(define-fun cost () Int (ite send 1 0))
(define-fun grant () Int (ite (and mail eligible) cap 0))

; Inductive invariant. Each send consumes one credit. Coalescing, expiry,
; loss and replay add none. Summing the inequality bounds sends in ANY finite
; prefix by initial potential + 10 per newly accepted eligible mail event.
; With no new mail the number of sends is finite, even across crossed frames.
; No delivery or liveness guarantee follows. A busy leg can have several grants.
(push)
(assert (or (< q-next 0) (> q-next cap) (< transit-next 0)
            (and send (or (< outgoing 0) (>= outgoing cap)))
            (> (+ next cost) (+ potential grant))))
(check-sat) ; expected: unsat
(pop)

; Coalescing is max, never sum, and lower budgets cannot displace live work.
(push)
(assert (and receive live eligible
             (or (< q-next q) (< q-next wire)
                 (and (distinct q-next q) (distinct q-next wire)))))
(check-sat) ; expected: unsat
(pop)

; A receive may increase THIS queue despite the global invariant.
(push)
(assert (and receive live eligible (= q 2) (= wire 7) (= q-next 7) (< next potential)))
(check-sat) ; expected: sat
(pop)
(push)
(assert (and mail eligible (= q 0) (= q-next cap) (= next (+ potential cap))))
(check-sat) ; expected: sat
(pop)
(push)
(assert (and send (= q 1) (= q-next 0) (= transit-next transit)))
(check-sat) ; expected: sat
(pop)

; Negative controls. Omitting the decrement loses strict progress. Adding
; independent incoming budgets instead of taking max can exceed the wire cap.
(push)
(assert (and send (> (+ other transit q cost) potential)))
(check-sat) ; expected: sat
(pop)
(push)
(assert (and receive live eligible (> (+ q wire) cap)))
(check-sat) ; expected: sat
(pop)
(exit)
