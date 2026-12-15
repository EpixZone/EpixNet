; Run with z3 control-policy.smt2. The unsat checks exclude forbidden outcomes.
; Sat checks exercise permitted paths and deliberately weaker alternatives.
;
; Abstract guards from epix-plugins/src/channel/ratchet_control.rs (resolve,
; current_rule, send_due) and epix-channel/src/control.rs (eligible, lease, CAS).
; The inputs describe the states sampled by the worker. Successful signature,
; key, name, finality and revocation checks are trusted. No claim that two RPCs
; are simultaneous or that a future revocation can undo a committed send.
; Times are nonnegative wall-clock milliseconds away from integer overflow.
(set-logic QF_LIA)
(declare-const copy Bool)             ; either sent-copy prefix
(declare-const same-name Bool)
(declare-const participated Bool)     ; this exact session, not conversation id
(declare-const tracked Bool)          ; due row survived deletion/disable
(declare-const distinct-devices Bool)
(declare-const exact-route Bool)      ; signed keys, names, pin and incarnation
(declare-const active-local Int)      ; 1 active, 0 unknown, -1 revoked
(declare-const active-peer Int)
(declare-const final-local Bool)
(declare-const final-peer Bool)
(declare-const allowed Bool)          ; linked, enabled, published, no hold,
                                      ; no tombstone, block or mute, sites ready
(declare-const same-snapshot Bool)    ; for siblings both checked in one snapshot
(declare-const unchanged Bool)        ; same verified route and rule after proof
(declare-const cas Bool)              ; exact session, still eligible in DB
(define-fun eligible () Bool (and tracked (ite copy same-name participated)))
(define-fun route ((peer-ok Bool)) Bool
  (and (= copy same-name) distinct-devices exact-route allowed
       final-local (= active-local 1) final-peer peer-ok
       (=> same-name same-snapshot)))

(declare-const bits Int)
(declare-const bytes Int)             ; smallest usable ciphertext bucket
(declare-const rln Bool)
(declare-const queued Int)
(declare-const failing Bool)
(define-fun budget () Bool
  (and (<= 0 bits) (<= bits 20) (<= 15380 bytes) (<= bytes 20480) (not rln)))
(define-fun pool () Bool (and budget (<= 0 queued) (< queued 4) (not failing)))
; The Mail binding and class are part of the verified rule. The bit threshold
; bounds requested difficulty, not actual hashes, wall time, or retry count.
; Assume one worker polling after a 60s sleep. This model covers successful
; staging per session. It does not bound attempts by concurrent workers.

(declare-const first Int)             ; first request in this coalesced burst
(declare-const jitter Int)
(declare-const last Int)              ; prior committed control, -1 if absent
(declare-const received Int)          ; last local receipt on the session
(declare-const selected Int)
(declare-const now Int)
(assert (and (<= 0 first) (<= 0 jitter) (<= jitter 60000) (<= (- 1) last)
             (<= first received) (<= selected now)))
; For a burst, the earliest live jittered deadline wins. An equivalent
; deadline can be represented by its originating request time and jitter.
(define-fun fresh () Int (+ first 30000 jitter))
(define-fun due () Int
  (ite (and (>= last 0) (> (+ last 300000) fresh)) (+ last 300000) fresh))
(define-fun lease () Bool
  (and (<= (- selected 86400000) due) (<= due selected)
       (> received 0) (<= received selected) (<= (- now received) 86400000)
       (< now (+ selected 300000))))
(define-fun ready () Bool (and eligible pool unchanged cas lease))
(define-fun stage () Bool (and ready (route (= active-peer 1))))

; No unsolicited ordinary session can respond. A sibling may do so only
; as a distinct device of the same positively confirmed identity.
(push)
(assert stage)
(assert (or (and (not copy) (not participated)) (distinct copy same-name)
            (and copy (not same-snapshot)) (not distinct-devices)
            (<= active-local 0) (<= active-peer 0) (not final-local)
            (not final-peer) (not exact-route) (not allowed) (not tracked)
            (not unchanged) (not cas)))
(check-sat) ; expected: unsat
(pop)
(push)
(assert stage)
(assert (or (> bits 20) (> bytes 20480) rln failing (>= queued 4)
            (< (- now first) 30000) (and (>= last 0) (< (- now last) 300000))
            (> (- now received) 86400000) (>= (- now selected) 300000)))
(check-sat) ; expected: unsat
(pop)
; Normal and sibling sends are reachable. Cooldown and polling can push a
; send beyond 90s, which is an upper bound only for the initial jittered delay.
(push)
(assert (and stage (not copy) (= bits 20) (= bytes 20480) (= queued 3)
             (>= last 0) (> (- now first) 90000)))
(check-sat) ; expected: sat
(pop)
(push)
(assert (and stage copy (not participated) (= (- now first) 30000)))
(check-sat) ; expected: sat
(pop)
; A weaker "not revoked" rule would allow an unconfirmed peer.
(push)
(assert (and ready (not copy) (= active-peer 0)
             (route (not (= active-peer (- 1)))) (not stage)))
(check-sat) ; expected: sat
(pop)

; Re-evaluate the current rule independently for an already staged control.
; The worker retires a capacity loser before any stronger proof or RLN call.
(declare-const age Int)
(declare-const capacity-rejected Bool)
(declare-const ciphertext Int)
(define-fun retry () Bool
  (and budget (not capacity-rejected) (<= 0 age) (< age 86400000) (= ciphertext bytes)))
(push)
(assert (and retry (or (< age 0) (>= age 86400000) capacity-rejected rln
                       (> bits 20) (< ciphertext 15380) (> ciphertext 20480)
                       (distinct ciphertext bytes))))
(check-sat) ; expected: unsat
(pop)
(push)
(assert (and retry (= age 86399999) (= ciphertext 20480) (= bits 20)))
(check-sat) ; expected: sat
(pop)

; Mail effects: epix-envelope/src/{multislot,indexer}.rs and the DB commit
; split. Verified established controls dispatch only to commit_control and
; never carry OutboundMessage. Ordinary payloads are kinds 0 and 1. Assume DB
; handlers implement their documented effects, as checked in tests/indexer/
; controls.rs. This is a dispatch proof, not verification of the SQL or
; ciphertext indistinguishability. Traffic timing can disclose processing.
(declare-const kind Int)
(declare-const version Int)
(declare-const remaining Int)
(declare-const bound-body Bool)
(declare-const zero-tail Bool)
(declare-const read-before Bool)
(declare-const read-if-indexed Bool) ; unconstrained effect for ordinary mail
(define-fun control () Bool
  (and (= version 2) (= kind 2) (<= 0 remaining) (< remaining 10)
       bound-body zero-tail))
(define-fun indexed () Bool (and (= version 2) (or (= kind 0) (= kind 1))))
(define-fun read-after () Bool (ite indexed read-if-indexed read-before))
(push)
(assert (and control (or indexed (distinct read-before read-after))))
(check-sat) ; expected: unsat
(pop)
(push)
(assert (and control read-before (= remaining 0)))
(check-sat) ; expected: sat
(pop)
(push)
(assert (and indexed read-before (distinct read-before read-after)))
(check-sat) ; expected: sat
(pop)
(exit)
