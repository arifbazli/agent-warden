use std::path::Path;
use std::sync::OnceLock;

use host::CapabilityDecision;
use wasmtime::{Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};
use wasmtime_wasi::p1::{self, WasiP1Ctx};
use wasmtime_wasi::{FsPerms, WasiCtxBuilder};

/// Instruction budget for one guest run (Wasmtime fuel units). The marker
/// guest needs a tiny fraction of this; a runaway guest traps instead of
/// spinning forever.
pub const FUEL_LIMIT: u64 = 50_000_000;
/// Linear-memory cap for one guest instance.
pub const MEMORY_LIMIT_BYTES: usize = 64 * 1024 * 1024;

const GUEST_WASM: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/execute_marker_write.wasm"));

/// The synthetic proving technique's fixed marker file name, written
/// inside the declared lab target directory.
pub const MARKER_FILE_NAME: &str = "synthetic-proving-marker.txt";

struct SandboxState {
    wasi: WasiP1Ctx,
    limits: StoreLimits,
}

/// The engine and compiled guest are built once per process and reused —
/// compiling the module with Cranelift on every run is the expensive part.
fn engine_and_module() -> anyhow::Result<&'static (Engine, Module)> {
    static CACHE: OnceLock<(Engine, Module)> = OnceLock::new();
    if let Some(cached) = CACHE.get() {
        return Ok(cached);
    }
    let mut config = Config::new();
    config.consume_fuel(true);
    let engine = Engine::new(&config)?;
    let module = Module::new(&engine, GUEST_WASM)?;
    Ok(CACHE.get_or_init(|| (engine, module)))
}

fn new_store(engine: &Engine, wasi: WasiP1Ctx) -> anyhow::Result<Store<SandboxState>> {
    let limits = StoreLimitsBuilder::new().memory_size(MEMORY_LIMIT_BYTES).instances(1).build();
    let mut store = Store::new(engine, SandboxState { wasi, limits });
    store.limiter(|s| &mut s.limits);
    store.set_fuel(FUEL_LIMIT)?;
    Ok(store)
}

/// Outcome of actually executing the synthetic proving technique's guest
/// module — a real execution and a real write.
#[derive(Debug)]
pub enum ExecutionOutcome {
    /// The guest wrote the marker successfully inside the capability-scoped
    /// target directory.
    Succeeded { detail: String },
    /// Either the capability check denied the write before any sandbox was
    /// constructed, or the WASI runtime itself rejected it.
    Failed { detail: String },
}

/// Actually executes the synthetic proving technique inside a
/// wasmtime/WASI Preview 1 sandbox, preopened only on `target_dir` (the
/// lab's declared local-directory target), with a fuel budget and a memory
/// cap.
///
/// Re-checks path containment with `host::evaluate_file_write` before
/// constructing any sandbox object (CONTEXT.md §2): if the marker path
/// resolves outside the workspace, this returns `Failed` and never
/// instantiates anything.
pub fn execute_synthetic_marker_write(workspace_root: &Path, target_dir: &Path) -> anyhow::Result<ExecutionOutcome> {
    let marker_path = target_dir.join(MARKER_FILE_NAME);

    if let CapabilityDecision::Denied { reason } = host::evaluate_file_write(workspace_root, &marker_path) {
        return Ok(ExecutionOutcome::Failed { detail: reason });
    }

    let (engine, module) = engine_and_module()?;

    let mut linker = Linker::new(engine);
    p1::add_to_linker_sync(&mut linker, |s: &mut SandboxState| &mut s.wasi)?;

    let mut builder = WasiCtxBuilder::new();
    builder.preopened_dir(target_dir, "/target", FsPerms::ReadWrite)?;
    builder.arg("execute_marker_write");
    builder.arg(format!("/target/{MARKER_FILE_NAME}"));
    builder.arg(research_agent::MARKER_CONTENT);
    let wasi = builder.build_p1();

    let mut store = new_store(engine, wasi)?;
    let instance = linker.instantiate(&mut store, module)?;
    let start = instance.get_typed_func::<(), ()>(&mut store, "_start")?;

    match start.call(&mut store, ()) {
        Ok(()) => Ok(ExecutionOutcome::Succeeded { detail: format!("wrote marker to {}", marker_path.display()) }),
        Err(e) => Ok(ExecutionOutcome::Failed { detail: e.to_string() }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn granted_marker_write_actually_executes_and_lands_on_disk() {
        let workspace = tempfile::tempdir().unwrap();
        let target_dir = workspace.path().join("target");
        std::fs::create_dir(&target_dir).unwrap();

        let outcome = execute_synthetic_marker_write(workspace.path(), &target_dir).unwrap();

        assert!(matches!(outcome, ExecutionOutcome::Succeeded { .. }));
        let written = std::fs::read_to_string(target_dir.join(MARKER_FILE_NAME)).unwrap();
        assert_eq!(written, research_agent::MARKER_CONTENT);
    }

    #[test]
    fn marker_path_outside_workspace_root_is_denied_before_sandbox_construction() {
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();

        let outcome = execute_synthetic_marker_write(workspace.path(), outside.path()).unwrap();

        match outcome {
            ExecutionOutcome::Failed { detail } => {
                assert!(detail.contains("outside the workspace root"), "got: {detail}")
            }
            ExecutionOutcome::Succeeded { .. } => panic!("a marker path outside the workspace root must never succeed"),
        }
        assert!(!outside.path().join(MARKER_FILE_NAME).exists(), "a denied write must never touch disk");
    }

    #[test]
    fn stores_are_fuel_limited() {
        let (engine, _) = engine_and_module().unwrap();
        let store = new_store(engine, WasiCtxBuilder::new().build_p1()).unwrap();
        assert_eq!(store.get_fuel().unwrap(), FUEL_LIMIT);
    }

    #[test]
    fn repeated_runs_reuse_the_compiled_module() {
        let a = engine_and_module().unwrap() as *const _;
        let b = engine_and_module().unwrap() as *const _;
        assert_eq!(a, b);
    }
}
