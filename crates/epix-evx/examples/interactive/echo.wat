;; A binary loopback. The page can send any bytes, including NUL and
;; incomplete UTF-8. Copy only the base64 payload between the two records.
(module
  (import "evx" "call" (func $call (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "{\"op\":\"session.binary\",\"output_b64\":\"")
  (data (i32.const 2048) "\",\"wait_ms\":100}")
  (func (export "run") (result i32)
    (local $size i32) (local $reply i32)
    (loop $exchange
      (memory.copy (i32.add (i32.const 37) (local.get $size)) (i32.const 2048) (i32.const 16))
      (local.set $reply (call $call (i32.const 0) (i32.add (i32.const 53) (local.get $size))
                                     (i32.const 4096) (i32.const 4096)))
      ;; {"ok":true,"input_b64":"..."} has a 24-byte prefix and 2-byte suffix.
      (local.set $size (i32.sub (local.get $reply) (i32.const 26)))
      (if (i32.or (i32.gt_u (local.get $size) (i32.const 1368))
                  (i32.ne (i32.load8_u (i32.const 4102)) (i32.const 116)))
        (then (return (i32.const 1))))
      (memory.copy (i32.const 37) (i32.const 4120) (local.get $size))
      (br $exchange))
    (i32.const 0)))
