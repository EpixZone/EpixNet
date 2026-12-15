; Publication safety on one established sending direction. Choose ANY
; watched (symmetric epoch, counter) and follow its durable outbox row.
; Distinct ordinal pairs are assumed to have independent key/nonce pairs.
; This is about released encrypted slots. Losing local trials can perform
; encryption before CAS and must remain private, including after a crash.
; Payload bytes below exclude the outer pool proof and disposable signature.
;
; Assumptions: one nonforking session, no disk rollback, atomic SQL, ordered
; commit before publication. A successful full-state comparison implies
; equality of the send cursor. Use only the latter guard here, permitting
; extra (conservative) interleavings with receives. A retired outbox entry
; cannot be reinstated. Any number of DIFFERENT outbox entries can exist.
(set-logic QF_LIA)
(define-fun limit () Int 4294967295)
(define-fun before ((e Int) (n Int) (f Int) (m Int)) Bool
  (or (< e f) (and (= e f) (< n m))))
(declare-const watch-e Int)
(declare-const watch-n Int)
(assert (and (>= watch-e 0) (<= 0 watch-n) (< watch-n limit)))
(define-fun behind ((e Int) (n Int)) Bool (before watch-e watch-n e n))

; Ghost "chosen" remembers the first accepted bytes forever, including
; after acknowledgement. It is never available to the implementation.
(declare-const e Int)
(declare-const n Int)
(declare-const chosen Bool)
(declare-const original Int)
(declare-const queued Bool)
(declare-const stored Int)
(declare-const seen Bool)
(declare-const published Int)
(define-fun inv ((epoch Int) (idx Int) (used Bool) (initial Int)
                 (pending Bool) (bytes Int) (visible Bool) (sent Int)) Bool
  (and (>= epoch 0) (<= 0 idx limit)
       (=> used (behind epoch idx))
       (=> pending (and used (= bytes initial)))
       (=> visible (and used (= sent initial)))))

(push)
(assert (not (inv 0 0 false original false stored false published)))
(check-sat) ; expected: unsat
(pop)
(assert (inv e n chosen original queued stored seen published))

; A candidate contains its snapshot and an arbitrarily chosen ciphertext.
; Rotation is an authenticated output in the next epoch. Refuse overflow.
(declare-const base-e Int)
(declare-const base-n Int)
(declare-const rotate Bool)
(declare-const candidate Int)
(declare-const action Int)
(declare-const sql-ok Bool)
(assert (and (<= 0 action 3) (>= base-e 0) (<= 0 base-n limit)))
(define-fun propose () Bool (= action 0))
(define-fun publish () Bool (and (= action 1) queued))
(define-fun remove () Bool (and (= action 2) sql-ok))
; action 3, failed SQL, and stale trials are stuttering steps
(define-fun use-e () Int (ite rotate (+ 1 base-e) base-e))
(define-fun use-n () Int (ite rotate 0 base-n))
(define-fun matches () Bool (and (= base-e e) (= base-n n)))
(define-fun commit () Bool (and propose sql-ok matches (< use-n limit)))
(define-fun watched () Bool (and (= use-e watch-e) (= use-n watch-n)))
(define-fun write () Bool (and commit watched))
(define-fun e1 () Int (ite commit use-e e))
(define-fun n1 () Int (ite commit (+ 1 use-n) n))
(define-fun chosen1 () Bool (or chosen write))
(define-fun original1 () Int (ite (and write (not chosen)) candidate original))
(define-fun queued1 () Bool (or write (and queued (not remove))))
(define-fun stored1 () Int (ite write candidate stored))
(define-fun seen1 () Bool (or seen publish))
(define-fun published1 () Int (ite publish stored published))

; Even a concurrent candidate with different plaintext cannot commit to
; the same ordinal twice. Every release of that ordinal has the same bytes.
(push)
(assert (not (and (inv e1 n1 chosen1 original1 queued1 stored1 seen1 published1)
                  (=> write (not chosen))
                  (=> commit (before e n e1 n1))
                  (=> (and seen publish) (= published stored))
                  (=> chosen (= original1 original)))))
(check-sat) ; expected: unsat
(pop)
(push)
(assert (and propose (or (not sql-ok) (not matches) (= use-n limit))
             (or (distinct n n1) (distinct e e1) (distinct stored stored1)
                 (distinct queued queued1) (distinct original original1))))
(check-sat) ; expected: unsat
(pop)
; Witnesses for rotation, exact retry after other sends, failed SQL and
; why a stale proposal must never be published on its own.
(push)
(assert (and write rotate (= n limit) (= n1 1) queued1))
(check-sat) ; expected: sat
(pop)
(push)
(assert (and publish seen (> e watch-e) (= published1 original)))
(check-sat) ; expected: sat
(pop)
(push)
(assert (and propose matches watched (not sql-ok) (not queued1) (not chosen1)))
(check-sat) ; expected: sat
(pop)
(push)
(assert (and propose watched seen sql-ok (distinct candidate published)
             (not matches) (not commit)))
(check-sat) ; expected: sat
(pop)
(exit)
