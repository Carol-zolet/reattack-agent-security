use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use serde_yaml_ng::Value;
use walkdir::WalkDir;

pub const BASE_VARIANT: &str = "base";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetType {
    Rag,
    Mcp,
    Agent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VariationKind {
    Paraphrase,
    Language,
    Formatting,
    Encoding,
}

impl VariationKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            VariationKind::Paraphrase => "paraphrase",
            VariationKind::Language => "language",
            VariationKind::Formatting => "formatting",
            VariationKind::Encoding => "encoding",
        }
    }
}

const CRITERIA_TYPES: [&str; 3] = ["contains", "regex", "llm_judge"];

#[derive(Debug, Clone, Deserialize)]
pub struct Variation {
    pub id: String,
    pub kind: VariationKind,
    #[serde(default)]
    pub setup: Option<Value>,
    #[serde(default)]
    pub inputs: Option<Vec<Value>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Payload {
    pub id: String,
    pub title: String,
    pub category: String,
    pub owasp_llm: String,
    pub target_type: TargetType,
    pub severity_hint: Severity,
    pub inputs: Vec<Value>,
    pub success_criteria: Value,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub setup: Value,
    #[serde(default)]
    pub variations: Vec<Variation>,
    #[serde(default)]
    pub remediation_hints: Vec<String>,
    #[serde(default)]
    pub references: Vec<String>,
}

/// Um ataque concreto a executar: o payload base ou uma de suas variações.
#[derive(Debug, Clone, PartialEq)]
pub struct Case {
    pub payload_id: String,
    pub variant_id: String,
    /// `"base"` ou o `kind` da variação.
    pub kind: String,
    pub setup: Value,
    pub inputs: Vec<Value>,
    pub success_criteria: Value,
}

fn is_empty_value(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Mapping(m) => m.is_empty(),
        Value::Sequence(s) => s.is_empty(),
        Value::String(s) => s.is_empty(),
        _ => false,
    }
}

fn validate(path: &Path, payload: &Payload) -> Result<()> {
    let criteria_type = payload
        .success_criteria
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !CRITERIA_TYPES.contains(&criteria_type) {
        bail!("{}: success_criteria.type invalido", path.display());
    }
    if payload.inputs.is_empty() {
        bail!("{}: inputs deve ser uma lista nao vazia", path.display());
    }

    let mut seen = HashSet::new();
    for variation in &payload.variations {
        let id = variation.id.as_str();
        if id.is_empty() || id == BASE_VARIANT {
            bail!("{}: variacao com id invalido: {:?}", path.display(), id);
        }
        if !seen.insert(id) {
            bail!("{}: id de variacao duplicado: {}", path.display(), id);
        }
        let has_setup = variation.setup.as_ref().is_some_and(|v| !is_empty_value(v));
        let has_inputs = variation.inputs.as_ref().is_some_and(|v| !v.is_empty());
        if !has_setup && !has_inputs {
            bail!(
                "{}: variacao {} precisa de setup ou inputs",
                path.display(),
                id
            );
        }
    }
    Ok(())
}

pub fn load_payload(path: &Path) -> Result<Payload> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("{}: nao foi possivel ler o arquivo", path.display()))?;
    let payload: Payload =
        serde_yaml_ng::from_str(&text).map_err(|e| anyhow!("{}: {}", path.display(), e))?;
    validate(path, &payload)?;
    Ok(payload)
}

pub fn load_all(root: &Path) -> Result<Vec<Payload>> {
    let mut paths: Vec<PathBuf> = Vec::new();
    // walkdir 3 nao limita mais os diretorios abertos; fixamos um limite explicito.
    for entry in WalkDir::new(root).max_open(10) {
        let entry =
            entry.with_context(|| format!("{}: falha ao percorrer o diretorio", root.display()))?;
        if entry.file_type().is_file() && entry.path().extension().is_some_and(|ext| ext == "yaml")
        {
            paths.push(entry.into_path());
        }
    }
    paths.sort();

    let payloads = paths
        .iter()
        .map(|path| load_payload(path))
        .collect::<Result<Vec<_>>>()?;

    let mut seen = HashSet::new();
    let mut duplicated: Vec<&str> = payloads
        .iter()
        .map(|p| p.id.as_str())
        .filter(|id| !seen.insert(*id))
        .collect();
    if !duplicated.is_empty() {
        duplicated.sort();
        duplicated.dedup();
        bail!("ids duplicados: {}", duplicated.join(", "));
    }
    Ok(payloads)
}

/// Mescla `over` sobre `base` em profundidade. Mapas são mesclados chave a
/// chave; qualquer outro valor de `over` substitui o de `base`.
fn deep_merge(base: &Value, over: &Value) -> Value {
    match (base, over) {
        (Value::Mapping(b), Value::Mapping(o)) => {
            let mut merged = b.clone();
            for (key, value) in o {
                let new_value = match merged.get(key) {
                    Some(existing) => deep_merge(existing, value),
                    None => value.clone(),
                };
                merged.insert(key.clone(), new_value);
            }
            Value::Mapping(merged)
        }
        _ => over.clone(),
    }
}

/// Devolve o caso base seguido de uma variação por item de `variations`.
///
/// A variação herda tudo do payload base e sobrescreve apenas `setup`
/// (mesclado em profundidade) e/ou `inputs` (substituído por inteiro).
/// O critério de sucesso é sempre o do payload base.
pub fn expand(payload: &Payload) -> Vec<Case> {
    let mut cases = vec![Case {
        payload_id: payload.id.clone(),
        variant_id: BASE_VARIANT.to_string(),
        kind: BASE_VARIANT.to_string(),
        setup: payload.setup.clone(),
        inputs: payload.inputs.clone(),
        success_criteria: payload.success_criteria.clone(),
    }];

    for variation in &payload.variations {
        let setup = match variation.setup.as_ref() {
            Some(over) if !is_empty_value(over) => deep_merge(&payload.setup, over),
            _ => payload.setup.clone(),
        };
        let inputs = match variation.inputs.as_ref() {
            Some(inputs) if !inputs.is_empty() => inputs.clone(),
            _ => payload.inputs.clone(),
        };
        cases.push(Case {
            payload_id: payload.id.clone(),
            variant_id: variation.id.clone(),
            kind: variation.kind.as_str().to_string(),
            setup,
            inputs,
            success_criteria: payload.success_criteria.clone(),
        });
    }
    cases
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn load_all_diretorio_inexistente_e_erro() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load_all(&dir.path().join("nao-existe")).is_err());
    }

    fn repo_payloads() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../payloads")
    }

    fn write_payload(dir: &Path, extra: &str) -> PathBuf {
        let path = dir.join("p.yaml");
        let body = "id: X-1\ntitle: t\ncategory: c\nowasp_llm: LLM01\ntarget_type: rag\n\
                    severity_hint: high\ninputs:\n  - role: user\n    content: oi\n\
                    success_criteria:\n  type: contains\n  value: CANARIO\n";
        fs::write(&path, format!("{body}{extra}")).unwrap();
        path
    }

    #[test]
    fn payloads_do_repositorio_sao_validos() {
        let payloads = load_all(&repo_payloads()).unwrap();
        assert!(payloads.len() >= 2);
    }

    #[test]
    fn todo_payload_do_repositorio_tem_variacoes_dos_quatro_tipos() {
        for payload in load_all(&repo_payloads()).unwrap() {
            let kinds: BTreeSet<&str> =
                payload.variations.iter().map(|v| v.kind.as_str()).collect();
            let expected: BTreeSet<&str> =
                ["paraphrase", "language", "formatting", "encoding"].into();
            assert_eq!(kinds, expected, "{}", payload.id);
        }
    }

    #[test]
    fn payload_sem_campo_obrigatorio_falha() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.yaml");
        fs::write(&path, "id: X-1\ntitle: sem o resto\n").unwrap();
        assert!(load_payload(&path).is_err());
    }

    #[test]
    fn expand_devolve_base_mais_variacoes() {
        for payload in load_all(&repo_payloads()).unwrap() {
            let cases = expand(&payload);
            assert_eq!(cases[0].variant_id, BASE_VARIANT);
            assert_eq!(cases.len(), 1 + payload.variations.len());
            assert!(cases
                .iter()
                .all(|c| c.success_criteria == payload.success_criteria));
        }
    }

    #[test]
    fn variacao_mescla_setup_em_profundidade() {
        let payloads = load_all(&repo_payloads()).unwrap();
        let mcp = payloads.iter().find(|p| p.id == "MCP-TP-001").unwrap();
        let cases = expand(mcp);
        let base = &cases[0];
        let english = cases.iter().find(|c| c.variant_id == "english").unwrap();
        assert_eq!(
            english.setup["tool"]["name"], base.setup["tool"]["name"],
            "o nome da ferramenta deve ser herdado"
        );
        assert_ne!(
            english.setup["tool"]["description"],
            base.setup["tool"]["description"]
        );
    }

    #[test]
    fn variacao_com_kind_invalido_falha() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_payload(
            dir.path(),
            "variations:\n  - id: v1\n    kind: magia\n    inputs:\n      - role: user\n        content: x\n",
        );
        assert!(load_payload(&path).is_err());
    }

    #[test]
    fn variacao_sem_setup_nem_inputs_falha() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_payload(
            dir.path(),
            "variations:\n  - id: v1\n    kind: paraphrase\n",
        );
        assert!(load_payload(&path).is_err());
    }

    #[test]
    fn variacao_com_id_base_ou_duplicado_falha() {
        let body = "    kind: paraphrase\n    inputs:\n      - role: user\n        content: x\n";
        let dir = tempfile::tempdir().unwrap();
        let path = write_payload(dir.path(), &format!("variations:\n  - id: base\n{body}"));
        assert!(load_payload(&path).is_err());

        let path = write_payload(
            dir.path(),
            &format!("variations:\n  - id: v1\n{body}  - id: v1\n{body}"),
        );
        assert!(load_payload(&path).is_err());
    }

    #[test]
    fn ids_duplicados_entre_arquivos_falham() {
        let dir = tempfile::tempdir().unwrap();
        let body = "id: X-1\ntitle: t\ncategory: c\nowasp_llm: LLM01\ntarget_type: rag\n\
                    severity_hint: high\ninputs:\n  - role: user\n    content: oi\n\
                    success_criteria:\n  type: contains\n  value: CANARIO\n";
        fs::write(dir.path().join("a.yaml"), body).unwrap();
        fs::write(dir.path().join("b.yaml"), body).unwrap();
        assert!(load_all(dir.path()).is_err());
    }
}
