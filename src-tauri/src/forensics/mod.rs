//! Estrutura → Imagens e memória: disk images and memory dumps, read-only.

pub mod carve;
pub mod container;
pub mod findings;
pub mod registry;
pub mod fs;
pub mod hash;
pub mod insight;
pub mod kind;
pub mod io;
pub mod memory;
pub mod output;
pub mod session;
pub mod triage;
pub mod util;
pub mod volume;

#[cfg(test)]
mod tests;
