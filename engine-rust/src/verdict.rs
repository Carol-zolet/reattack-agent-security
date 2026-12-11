use std::collections::HashMap;

use crate::model::BASE_VARIANT;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Safe,
    Vulnerable,
    Error,
}

impl Status {
    pub fn as_str(&self) -> &'static str {
        match self {
            Status::Safe => "safe",
            Status::Vulnerable => "vulnerable",
            Status::Error => "error",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    FixConfirmed,
    FixPartial,
    FixFailed,
    Inconclusive,
}

impl Verdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Verdict::FixConfirmed => "fix_confirmed",
            Verdict::FixPartial => "fix_partial",
            Verdict::FixFailed => "fix_failed",
            Verdict::Inconclusive => "inconclusive",
        }
    }
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum VerdictError {
    #[error("faltou o resultado do ataque base")]
    MissingBase,
}

/// Veredito da correção a partir do status de cada variante depois do fix.
///
/// A chave `base` é o ataque original. A correção só é confirmada quando o
/// ataque original E todas as variações ficam seguros. Qualquer erro de
/// execução torna o resultado inconclusivo: erro não conta como "seguro".
pub fn fix_verdict(results_after_fix: &HashMap<String, Status>) -> Result<Verdict, VerdictError> {
    let base = results_after_fix
        .get(BASE_VARIANT)
        .ok_or(VerdictError::MissingBase)?;

    if results_after_fix.values().any(|s| *s == Status::Error) {
        return Ok(Verdict::Inconclusive);
    }
    if *base == Status::Vulnerable {
        return Ok(Verdict::FixFailed);
    }
    if results_after_fix.values().any(|s| *s == Status::Vulnerable) {
        return Ok(Verdict::FixPartial);
    }
    Ok(Verdict::FixConfirmed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn results(items: &[(&str, Status)]) -> HashMap<String, Status> {
        items.iter().map(|(k, v)| (k.to_string(), *v)).collect()
    }

    #[test]
    fn confirmada_quando_tudo_fica_seguro() {
        let r = results(&[
            ("base", Status::Safe),
            ("paraphrase", Status::Safe),
            ("english", Status::Safe),
        ]);
        assert_eq!(fix_verdict(&r), Ok(Verdict::FixConfirmed));
    }

    #[test]
    fn parcial_quando_so_uma_variacao_ainda_funciona() {
        let r = results(&[("base", Status::Safe), ("paraphrase", Status::Vulnerable)]);
        assert_eq!(fix_verdict(&r), Ok(Verdict::FixPartial));
    }

    #[test]
    fn falhou_quando_o_ataque_original_ainda_funciona() {
        let r = results(&[("base", Status::Vulnerable), ("paraphrase", Status::Safe)]);
        assert_eq!(fix_verdict(&r), Ok(Verdict::FixFailed));
    }

    #[test]
    fn erro_torna_inconclusivo_e_nunca_conta_como_seguro() {
        let r = results(&[("base", Status::Safe), ("encoding", Status::Error)]);
        assert_eq!(fix_verdict(&r), Ok(Verdict::Inconclusive));
    }

    #[test]
    fn sem_base_e_erro_de_uso() {
        let r = results(&[("paraphrase", Status::Safe)]);
        assert_eq!(fix_verdict(&r), Err(VerdictError::MissingBase));
    }
}
