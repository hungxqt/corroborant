//! Host bindings for the `sca-analyzer` (`corroborant:sca@0.1.0`) and
//! `static-analyzer` (`corroborant:static-analysis@0.1.0`) worlds.

wasmtime::component::bindgen!({
    world: "sca-analyzer",
    path: "../corro-plugin-sdk/wit",
});

/// Bindings for the first-party static, secret, and IaC analyzer world (P1.5).
pub(crate) mod static_bindings {
    wasmtime::component::bindgen!({
        world: "static-analyzer",
        path: "../corro-plugin-sdk/wit-static",
    });
}
