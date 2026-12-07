//! File-backed executable ELF ranges and linear x86-64 disassembly.
//!
//! ```no_run
//! use vulnFuzz::{loader::vF_load, disasm::vF_disasm_raw_bytes};
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let image = vF_load("program.elf")?;
//! println!("entry ELF VA: {:#x}", image.entry());
//! for range in image.executable_ranges() {
//!     let bytes = image.read_va(range.address, range.bytes.len()).ok_or("unmapped VA")?;
//!     let decoded = vF_disasm_raw_bytes(bytes, range.address)?;
//!     println!("{} decoded bytes; remaining: {:?}", decoded.decoded_bytes, decoded.remaining);
//! }
//! # Ok(())
//! # }
//! ```

pub mod agent;
pub mod analysis;
pub mod backend;
pub mod campaign;
pub mod cli;
pub mod context_patch;
pub mod corpus;
pub mod coverage;
pub mod disasm;
pub mod discovery;
pub mod dse;
pub mod dynamic_cfg;
pub mod effects;
pub mod episode;
pub mod fuzz;
pub mod loader;
pub mod mapping;
pub mod minimize;
pub mod model;
pub mod path_predicate;
pub mod probes;
pub mod propagation;
pub mod replay;
pub mod report;
pub mod runner;
pub mod scenario;
pub mod scenario_mutations;
pub mod solver;
pub mod state_graph;
pub mod store;
pub mod symbolic;
pub mod system_pipeline;
pub mod trace;
pub mod user_pipeline;
