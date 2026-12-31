;; A hand-written analyzer for the `corroborant:sca@0.1.0` contract, used by the sandbox tests.
;; The first byte of the first input path selects what it does:
;;
;;   e  entropy: reads both clocks and every random source and reports what it saw as a gap
;;   f  filesystem: asks for the preopened directories and fails when there is none
;;   h  hog: grows its memory until that fails
;;   n  network: tries to create a TCP socket and fails with the WASI error code it gets
;;   o  output: returns a gap whose detail is 512 KiB long
;;   s  spin: loops forever
;;
;; Anything else returns an empty inventory.
(component
  ;; The contract's types.
  (type $sca-types (instance
    (type $t-input-file (record (field "path" string) (field "bytes" (list u8))))
    (export "input-file" (type $input-file (eq $t-input-file)))
    (type $t-ecosystem (enum "cargo" "npm" "go" "pypi"))
    (export "ecosystem" (type $ecosystem (eq $t-ecosystem)))
    (type $t-origin (enum "registry" "git" "path" "url"))
    (export "origin" (type $origin (eq $t-origin)))
    (type $t-hash-algorithm (enum "md5" "sha1" "sha256" "sha384" "sha512" "go-h1"))
    (export "hash-algorithm" (type $hash-algorithm (eq $t-hash-algorithm)))
    (type $t-checksum (record (field "algorithm" $hash-algorithm) (field "value" string)))
    (export "checksum" (type $checksum (eq $t-checksum)))
    (type $t-component (record
      (field "ecosystem" $ecosystem)
      (field "name" string)
      (field "version" (option string))
      (field "origin" $origin)
      (field "locations" (list string))
      (field "checksums" (list $checksum))
      (field "checksum-withheld" bool)
      (field "lockfiles" (list string))))
    (export "component" (type $component (eq $t-component)))
    (type $t-edge (record (field "parent" u32) (field "child" u32)))
    (export "edge" (type $edge (eq $t-edge)))
    (type $t-gap-reason
      (enum "parse-error" "unsupported-format" "missing-lockfile" "unpinned-version" "resource-limit"))
    (export "gap-reason" (type $gap-reason (eq $t-gap-reason)))
    (type $t-coverage-gap
      (record (field "path" string) (field "reason" $gap-reason) (field "detail" string)))
    (export "coverage-gap" (type $coverage-gap (eq $t-coverage-gap)))
    (type $t-analyze-output (record
      (field "components" (list $component))
      (field "edges" (list $edge))
      (field "gaps" (list $coverage-gap))))
    (export "analyze-output" (type $analyze-output (eq $t-analyze-output)))))
  (import "corroborant:sca/types@0.1.0" (instance $sca (type $sca-types)))
  (alias export $sca "input-file" (type $input-file))
  (alias export $sca "analyze-output" (type $analyze-output))

  ;; WASI: clocks and random sources.
  (type $wall-clock-type (instance
    (type $t-datetime (record (field "seconds" u64) (field "nanoseconds" u32)))
    (export "datetime" (type $datetime (eq $t-datetime)))
    (export "now" (func (result $datetime)))))
  (import "wasi:clocks/wall-clock@0.2.0" (instance $wasi-wall-clock (type $wall-clock-type)))
  (import "wasi:clocks/monotonic-clock@0.2.0"
    (instance $wasi-monotonic-clock (export "now" (func (result u64)))))
  (import "wasi:random/random@0.2.0"
    (instance $wasi-random (export "get-random-u64" (func (result u64)))))
  (import "wasi:random/insecure@0.2.0"
    (instance $wasi-insecure (export "get-insecure-random-u64" (func (result u64)))))
  (import "wasi:random/insecure-seed@0.2.0"
    (instance $wasi-insecure-seed (export "insecure-seed" (func (result (tuple u64 u64))))))

  ;; WASI: the filesystem's preopened directories.
  (import "wasi:filesystem/types@0.2.0"
    (instance $wasi-filesystem-types (export "descriptor" (type (sub resource)))))
  (alias export $wasi-filesystem-types "descriptor" (type $descriptor))
  (type $preopens-type (instance
    (alias outer 1 $descriptor (type $d))
    (type $own-descriptor (own $d))
    (type $directories (list (tuple $own-descriptor string)))
    (export "get-directories" (func (result $directories)))))
  (import "wasi:filesystem/preopens@0.2.0" (instance $wasi-preopens (type $preopens-type)))

  ;; WASI: TCP sockets.
  (type $network-type (instance
    (type $t-error-code (enum
      "unknown" "access-denied" "not-supported" "invalid-argument" "out-of-memory" "timeout"
      "concurrency-conflict" "not-in-progress" "would-block" "invalid-state" "new-socket-limit"
      "address-not-bindable" "address-in-use" "remote-unreachable" "connection-refused"
      "connection-reset" "connection-aborted" "datagram-too-large" "name-unresolvable"
      "temporary-resolver-failure" "permanent-resolver-failure"))
    (export "error-code" (type $error-code (eq $t-error-code)))
    (type $t-family (enum "ipv4" "ipv6"))
    (export "ip-address-family" (type $family (eq $t-family)))))
  (import "wasi:sockets/network@0.2.0" (instance $wasi-network (type $network-type)))
  (alias export $wasi-network "error-code" (type $error-code))
  (alias export $wasi-network "ip-address-family" (type $ip-address-family))
  (import "wasi:sockets/tcp@0.2.0"
    (instance $wasi-tcp (export "tcp-socket" (type (sub resource)))))
  (alias export $wasi-tcp "tcp-socket" (type $tcp-socket))
  (type $tcp-create-socket-type (instance
    (alias outer 1 $error-code (type $e))
    (alias outer 1 $ip-address-family (type $f))
    (alias outer 1 $tcp-socket (type $s))
    (type $own-socket (own $s))
    (type $created (result $own-socket (error $e)))
    (export "create-tcp-socket" (func (param "address-family" $f) (result $created)))))
  (import "wasi:sockets/tcp-create-socket@0.2.0"
    (instance $wasi-tcp-create-socket (type $tcp-create-socket-type)))

  ;; Linear memory and a bump allocator, shared by the lowered imports and the main module.
  (core module $runtime-module
    (memory (export "memory") 32)
    (global $heap (mut i32) (i32.const 65536))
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

  (core func $wall-now (canon lower (func $wasi-wall-clock "now") (memory $memory)))
  (core func $monotonic-now (canon lower (func $wasi-monotonic-clock "now")))
  (core func $random-u64 (canon lower (func $wasi-random "get-random-u64")))
  (core func $insecure-u64 (canon lower (func $wasi-insecure "get-insecure-random-u64")))
  (core func $insecure-seed (canon lower (func $wasi-insecure-seed "insecure-seed") (memory $memory)))
  (core func $get-directories
    (canon lower (func $wasi-preopens "get-directories") (memory $memory) (realloc $realloc)))
  (core func $create-tcp-socket
    (canon lower (func $wasi-tcp-create-socket "create-tcp-socket") (memory $memory)))
  (core instance $wasi
    (export "wall-now" (func $wall-now))
    (export "monotonic-now" (func $monotonic-now))
    (export "random-u64" (func $random-u64))
    (export "insecure-u64" (func $insecure-u64))
    (export "insecure-seed" (func $insecure-seed))
    (export "get-directories" (func $get-directories))
    (export "create-tcp-socket" (func $create-tcp-socket)))

  ;; Memory layout: 0..16 results of lowered calls, 16..44 the result of `analyze`, 64..84 one
  ;; coverage gap, 128..144 entropy letters, 256.. constant strings, 64 KiB.. the allocator's
  ;; heap, 1 MiB.. 512 KiB of zero bytes for the output flood.
  (core module $main-module
    (import "runtime" "memory" (memory 1))
    (import "wasi" "wall-now" (func $wall-now (param i32)))
    (import "wasi" "monotonic-now" (func $monotonic-now (result i64)))
    (import "wasi" "random-u64" (func $random-u64 (result i64)))
    (import "wasi" "insecure-u64" (func $insecure-u64 (result i64)))
    (import "wasi" "insecure-seed" (func $insecure-seed (param i32)))
    (import "wasi" "get-directories" (func $get-directories (param i32)))
    (import "wasi" "create-tcp-socket" (func $create-tcp-socket (param i32 i32)))
    (data (i32.const 256) "entropy")
    (data (i32.const 272) "no-preopened-directory")
    (data (i32.const 304) "preopened-directory")
    (data (i32.const 336) "tcp-socket-created")
    (data (i32.const 368) "tcp-error-")

    ;; ok(output) with no component, no edge and the one gap at 64.
    (func $one-gap (param $path i32) (param $path-len i32) (param $detail i32) (param $detail-len i32)
      (result i32)
      (i32.store (i32.const 64) (local.get $path))
      (i32.store (i32.const 68) (local.get $path-len))
      (i32.store8 (i32.const 72) (i32.const 0))
      (i32.store (i32.const 76) (local.get $detail))
      (i32.store (i32.const 80) (local.get $detail-len))
      (i32.store8 (i32.const 16) (i32.const 0))
      (i32.store (i32.const 36) (i32.const 64))
      (i32.store (i32.const 40) (i32.const 1))
      (i32.const 16))

    ;; err(message)
    (func $fail (param $message i32) (param $len i32) (result i32)
      (i32.store8 (i32.const 16) (i32.const 1))
      (i32.store (i32.const 20) (local.get $message))
      (i32.store (i32.const 24) (local.get $len))
      (i32.const 16))

    (func $entropy (result i32)
      (local $x i64)
      (local $i i32)
      (call $wall-now (i32.const 0))
      (local.set $x
        (i64.xor (i64.load (i32.const 0)) (i64.extend_i32_u (i32.load (i32.const 8)))))
      (local.set $x (i64.xor (local.get $x) (call $monotonic-now)))
      (local.set $x (i64.xor (local.get $x) (call $random-u64)))
      (local.set $x (i64.xor (local.get $x) (i64.rotl (call $insecure-u64) (i64.const 17))))
      (call $insecure-seed (i32.const 0))
      (local.set $x (i64.xor (local.get $x) (i64.rotl (i64.load (i32.const 0)) (i64.const 29))))
      (local.set $x (i64.xor (local.get $x) (i64.rotl (i64.load (i32.const 8)) (i64.const 43))))
      (loop $letters
        (i32.store8
          (i32.add (i32.const 128) (local.get $i))
          (i32.add
            (i32.const 97)
            (i32.wrap_i64
              (i64.and
                (i64.shr_u (local.get $x) (i64.extend_i32_u (i32.mul (local.get $i) (i32.const 4))))
                (i64.const 15)))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br_if $letters (i32.lt_u (local.get $i) (i32.const 16))))
      (call $one-gap (i32.const 256) (i32.const 7) (i32.const 128) (i32.const 16)))

    (func $filesystem (result i32)
      (call $get-directories (i32.const 0))
      (if (result i32) (i32.eqz (i32.load (i32.const 4)))
        (then (call $fail (i32.const 272) (i32.const 22)))
        (else (call $fail (i32.const 304) (i32.const 19)))))

    (func $hog (result i32)
      (loop $more
        (br_if $more (i32.ne (memory.grow (i32.const 16)) (i32.const -1))))
      (i32.const 16))

    (func $network (result i32)
      (local $code i32)
      (call $create-tcp-socket (i32.const 0) (i32.const 0))
      (if (result i32) (i32.eqz (i32.load8_u (i32.const 0)))
        (then (call $fail (i32.const 336) (i32.const 18)))
        (else
          (local.set $code (i32.load8_u (i32.const 4)))
          (i32.store8 (i32.const 378)
            (i32.add (i32.const 48) (i32.div_u (local.get $code) (i32.const 10))))
          (i32.store8 (i32.const 379)
            (i32.add (i32.const 48) (i32.rem_u (local.get $code) (i32.const 10))))
          (call $fail (i32.const 368) (i32.const 12)))))

    (func $flood (result i32)
      (call $one-gap (i32.const 0) (i32.const 0) (i32.const 1048576) (i32.const 524288)))

    (func (export "analyze") (param $files i32) (param $count i32) (result i32)
      (local $mode i32)
      (if (i32.eqz (local.get $count)) (then (return (i32.const 16))))
      (if (i32.eqz (i32.load offset=4 (local.get $files))) (then (return (i32.const 16))))
      (local.set $mode (i32.load8_u (i32.load (local.get $files))))
      (if (i32.eq (local.get $mode) (i32.const 101)) (then (return (call $entropy))))
      (if (i32.eq (local.get $mode) (i32.const 102)) (then (return (call $filesystem))))
      (if (i32.eq (local.get $mode) (i32.const 104)) (then (return (call $hog))))
      (if (i32.eq (local.get $mode) (i32.const 110)) (then (return (call $network))))
      (if (i32.eq (local.get $mode) (i32.const 111)) (then (return (call $flood))))
      (if (i32.eq (local.get $mode) (i32.const 115)) (then (loop $forever (br $forever))))
      (i32.const 16)))
  (core instance $main
    (instantiate $main-module (with "runtime" (instance $runtime)) (with "wasi" (instance $wasi))))

  (func (export "analyze")
    (param "files" (list $input-file))
    (result (result $analyze-output (error string)))
    (canon lift (core func $main "analyze") (memory $memory) (realloc $realloc))))
