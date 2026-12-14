pub use evx_validation::features::wasm_features;
use evx_validation::features::WasmFeatures;

/// Apply the same choices to a Wasmtime configuration: clear every feature,
/// then enable exactly [`wasm_features`]. Proposals compiled out of this
/// build (threads, GC, reference types, exceptions, the component model) are
/// unavailable regardless; this keeps the two sources identical.
pub fn apply(config: &mut wasmtime::Config) {
    config.wasm_features(WasmFeatures::all(), false);
    config.wasm_features(wasm_features(), true);
}
