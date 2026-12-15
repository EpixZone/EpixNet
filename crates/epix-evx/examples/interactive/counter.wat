;; A one-digit counter for a page with + and - buttons. All state lives
;; in this instance. The page receives a digit on startup and after input.
(module
  (import "evx" "call" (func $call (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  ;; The last hex digit of the output byte is the count, at offset 31.
  (data (i32.const 0)  "{\"op\":\"terminal.io\",\"output\":\"30\",\"wait_ms\":200}")
  (data (i32.const 64) "{\"op\":\"terminal.io\",\"output\":\"\",\"wait_ms\":200}")

  (func (export "run") (result i32)
    (local $count i32) (local $send i32) (local $n i32) (local $i i32)
    (local $key i32)
    (local.set $send (i32.const 1))
    (loop $poll
      (if (local.get $send)
        (then
          (i32.store8 (i32.const 31) (i32.add (i32.const 48) (local.get $count)))
          (local.set $n (call $call (i32.const 0) (i32.const 48) (i32.const 256) (i32.const 4096))))
        (else
          (local.set $n (call $call (i32.const 64) (i32.const 46) (i32.const 256) (i32.const 4096)))))
      ;; Compact success reply {"ok":true,"input":"..."} has 20 prefix
      ;; bytes, two hex characters per input byte, then two suffix bytes.
      (if (i32.or (i32.lt_s (local.get $n) (i32.const 22))
                  (i32.ne (i32.load8_u (i32.const 262)) (i32.const 116)))
        (then (return (i32.const 1))))
      (local.set $send (i32.const 0))
      (local.set $i (i32.const 20))
      (block $done
        (loop $keys
          (br_if $done (i32.gt_u (i32.add (local.get $i) (i32.const 4)) (local.get $n)))
          (local.set $key (i32.load16_u offset=256 (local.get $i)))
          ;; Little-endian ASCII pairs "2b" and "2d" encode + and -.
          (if (i32.eq (local.get $key) (i32.const 0x6232))
            (then (local.set $count (i32.add (local.get $count) (i32.const 1)))))
          (if (i32.eq (local.get $key) (i32.const 0x6432))
            (then (local.set $count (i32.add (local.get $count) (i32.const 9)))))
          (local.set $count (i32.rem_u (local.get $count) (i32.const 10)))
          (local.set $send (i32.const 1))
          (local.set $i (i32.add (local.get $i) (i32.const 2)))
          (br $keys)))
      (br $poll))
    (i32.const 0)))
