//! Motor em Rust do `reattack`.
//!
//! Mesmo contrato do motor em Python: lê os mesmos payloads YAML, expande as
//! variações e aplica a mesma regra de veredito da correção.

pub mod alvo;
pub mod judge;
pub mod model;
pub mod runner;
pub mod verdict;
