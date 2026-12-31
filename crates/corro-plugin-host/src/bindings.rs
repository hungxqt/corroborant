//! Host bindings for the `sca-analyzer` world of `corroborant:sca@0.1.0`, generated from the
//! WIT in `corro-plugin-sdk`.

wasmtime::component::bindgen!({
    world: "sca-analyzer",
    path: "../corro-plugin-sdk/wit",
});
