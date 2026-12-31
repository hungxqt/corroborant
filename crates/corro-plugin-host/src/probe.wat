;; The sandbox probe component: `spin` never returns, so only fuel or the deadline can stop it;
;; `grow` asks for more linear memory, so only the memory limit can refuse it.
(component
  (core module $probe
    (memory (export "memory") 1)
    (func (export "spin")
      (loop $forever (br $forever)))
    (func (export "grow") (param $pages i32) (result i32)
      (memory.grow (local.get $pages))))
  (core instance $instance (instantiate $probe))
  (func (export "spin") (canon lift (core func $instance "spin")))
  (func (export "grow") (param "pages" u32) (result s32)
    (canon lift (core func $instance "grow"))))
