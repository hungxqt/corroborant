;; A hand-written component that reports what the sandbox's WASI context shows a guest:
;; clocks, a sleep, the random sources and the environment. Used by the sandbox tests.
(component
  (type $poll-type (instance
    (export "pollable" (type $pollable (sub resource)))
    (type $borrow-pollable (borrow $pollable))
    (export "[method]pollable.block" (func (param "self" $borrow-pollable)))))
  (import "wasi:io/poll@0.2.0" (instance $wasi-poll (type $poll-type)))
  (alias export $wasi-poll "pollable" (type $pollable))
  (type $monotonic-clock-type (instance
    (alias outer 1 $pollable (type $p))
    (type $own-pollable (own $p))
    (export "now" (func (result u64)))
    (export "subscribe-duration" (func (param "when" u64) (result $own-pollable)))))
  (import "wasi:clocks/monotonic-clock@0.2.0"
    (instance $wasi-monotonic-clock (type $monotonic-clock-type)))
  (type $wall-clock-type (instance
    (type $t-datetime (record (field "seconds" u64) (field "nanoseconds" u32)))
    (export "datetime" (type $datetime (eq $t-datetime)))
    (export "now" (func (result $datetime)))))
  (import "wasi:clocks/wall-clock@0.2.0" (instance $wasi-wall-clock (type $wall-clock-type)))
  (import "wasi:random/random@0.2.0"
    (instance $wasi-random (export "get-random-u64" (func (result u64)))))
  (import "wasi:random/insecure@0.2.0"
    (instance $wasi-insecure (export "get-insecure-random-u64" (func (result u64)))))
  (import "wasi:random/insecure-seed@0.2.0"
    (instance $wasi-insecure-seed (export "insecure-seed" (func (result (tuple u64 u64))))))
  (import "wasi:cli/environment@0.2.0" (instance $wasi-environment
    (export "get-environment" (func (result (list (tuple string string)))))
    (export "get-arguments" (func (result (list string))))
    (export "initial-cwd" (func (result (option string))))))

  (core module $runtime-module
    (memory (export "memory") 1)
    (global $heap (mut i32) (i32.const 1024))
    (func (export "realloc") (param $old i32) (param $old-size i32) (param $align i32) (param $size i32)
      (result i32)
      (local $ptr i32)
      (local $end i32)
      (local.set $ptr
        (i32.and
          (i32.add (global.get $heap) (i32.sub (local.get $align) (i32.const 1)))
          (i32.sub (i32.const 0) (local.get $align))))
      (local.set $end (i32.add (local.get $ptr) (local.get $size)))
      (block $fits
        (loop $grow
          (br_if $fits
            (i64.le_u
              (i64.extend_i32_u (local.get $end))
              (i64.mul (i64.extend_i32_u (memory.size)) (i64.const 65536))))
          (br_if $grow (i32.ne (memory.grow (i32.const 1)) (i32.const -1)))
          (unreachable)))
      (global.set $heap (local.get $end))
      (local.get $ptr)))
  (core instance $runtime (instantiate $runtime-module))
  (alias core export $runtime "memory" (core memory $memory))
  (alias core export $runtime "realloc" (core func $realloc))

  (core func $block (canon lower (func $wasi-poll "[method]pollable.block")))
  (core func $drop-pollable (canon resource.drop $pollable))
  (core func $monotonic-now (canon lower (func $wasi-monotonic-clock "now")))
  (core func $subscribe-duration (canon lower (func $wasi-monotonic-clock "subscribe-duration")))
  (core func $wall-now (canon lower (func $wasi-wall-clock "now") (memory $memory)))
  (core func $random-u64 (canon lower (func $wasi-random "get-random-u64")))
  (core func $insecure-u64 (canon lower (func $wasi-insecure "get-insecure-random-u64")))
  (core func $insecure-seed (canon lower (func $wasi-insecure-seed "insecure-seed") (memory $memory)))
  (core func $get-environment
    (canon lower (func $wasi-environment "get-environment") (memory $memory) (realloc $realloc)))
  (core func $get-arguments
    (canon lower (func $wasi-environment "get-arguments") (memory $memory) (realloc $realloc)))
  (core func $initial-cwd
    (canon lower (func $wasi-environment "initial-cwd") (memory $memory) (realloc $realloc)))
  (core instance $wasi
    (export "block" (func $block))
    (export "drop-pollable" (func $drop-pollable))
    (export "monotonic-now" (func $monotonic-now))
    (export "subscribe-duration" (func $subscribe-duration))
    (export "wall-now" (func $wall-now))
    (export "random-u64" (func $random-u64))
    (export "insecure-u64" (func $insecure-u64))
    (export "insecure-seed" (func $insecure-seed))
    (export "get-environment" (func $get-environment))
    (export "get-arguments" (func $get-arguments))
    (export "initial-cwd" (func $initial-cwd)))

  (core module $main-module
    (import "runtime" "memory" (memory 1))
    (import "wasi" "block" (func $block (param i32)))
    (import "wasi" "drop-pollable" (func $drop-pollable (param i32)))
    (import "wasi" "monotonic-now" (func $monotonic-now (result i64)))
    (import "wasi" "subscribe-duration" (func $subscribe-duration (param i64) (result i32)))
    (import "wasi" "wall-now" (func $wall-now (param i32)))
    (import "wasi" "random-u64" (func $random-u64 (result i64)))
    (import "wasi" "insecure-u64" (func $insecure-u64 (result i64)))
    (import "wasi" "insecure-seed" (func $insecure-seed (param i32)))
    (import "wasi" "get-environment" (func $get-environment (param i32)))
    (import "wasi" "get-arguments" (func $get-arguments (param i32)))
    (import "wasi" "initial-cwd" (func $initial-cwd (param i32)))
    ;; Nanoseconds since the Unix epoch.
    (func (export "wall-clock") (result i64)
      (call $wall-now (i32.const 16))
      (i64.add
        (i64.mul (i64.load (i32.const 16)) (i64.const 1000000000))
        (i64.extend_i32_u (i32.load (i32.const 24)))))
    (func (export "monotonic-clock") (result i64) (call $monotonic-now))
    ;; Waits for `nanos` and returns the monotonic clock afterwards.
    (func (export "sleep") (param $nanos i64) (result i64)
      (local $pollable i32)
      (local.set $pollable (call $subscribe-duration (local.get $nanos)))
      (call $block (local.get $pollable))
      (call $drop-pollable (local.get $pollable))
      (call $monotonic-now))
    (func (export "random") (result i64) (call $random-u64))
    (func (export "insecure-random") (result i64) (call $insecure-u64))
    (func (export "insecure-seed") (result i64)
      (call $insecure-seed (i32.const 16))
      (i64.xor (i64.load (i32.const 16)) (i64.load (i32.const 24))))
    ;; Environment variables plus arguments plus 1 when a working directory is set.
    (func (export "environment") (result i32)
      (call $get-environment (i32.const 32))
      (call $get-arguments (i32.const 40))
      (call $initial-cwd (i32.const 48))
      (i32.add
        (i32.add (i32.load (i32.const 36)) (i32.load (i32.const 44)))
        (i32.load8_u (i32.const 48)))))
  (core instance $main
    (instantiate $main-module (with "runtime" (instance $runtime)) (with "wasi" (instance $wasi))))

  (func (export "wall-clock") (result u64) (canon lift (core func $main "wall-clock")))
  (func (export "monotonic-clock") (result u64) (canon lift (core func $main "monotonic-clock")))
  (func (export "sleep") (param "nanos" u64) (result u64) (canon lift (core func $main "sleep")))
  (func (export "random") (result u64) (canon lift (core func $main "random")))
  (func (export "insecure-random") (result u64) (canon lift (core func $main "insecure-random")))
  (func (export "insecure-seed") (result u64) (canon lift (core func $main "insecure-seed")))
  (func (export "environment") (result u32) (canon lift (core func $main "environment"))))
