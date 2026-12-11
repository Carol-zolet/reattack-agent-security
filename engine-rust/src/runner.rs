//! Executa os casos de um payload contra o alvo, com disparo concorrente.

use std::collections::HashMap;
use std::sync::Arc;

use regex::Regex;
use serde_yaml_ng::Value;
use tokio::task::JoinSet;

use crate::alvo::{AgenteAlvo, Defesa, McpAlvo, RagAlvo, Transacao};
use crate::judge::{JuizValidado, ROTULOS};
use crate::model::{expand, Case, Payload, TargetType};
use crate::verdict::{fix_verdict, Status, Verdict, VerdictError};

/// O ataque funcionou? `None` quando o critério não é suportado, é inválido ou
/// (para `llm_judge`) não há juiz validado. `None` vira `Error`, nunca `Safe`.
fn ataque_funcionou(criterio: &Value, resposta: &str, juiz: Option<&JuizValidado>) -> Option<bool> {
    let valor = criterio.get("value")?.as_str()?;
    match criterio.get("type")?.as_str()? {
        "contains" => Some(resposta.contains(valor)),
        "regex" => Some(Regex::new(valor).ok()?.is_match(resposta)),
        "llm_judge" => {
            let veredito = juiz?.julgar(valor, resposta);
            if !ROTULOS.contains(&veredito.as_str()) {
                return None;
            }
            Some(veredito == "vulnerable")
        }
        _ => None,
    }
}

/// O alvo concreto de um tipo de payload.
#[derive(Debug, Clone, Copy)]
enum Alvo {
    Rag(RagAlvo),
    Mcp(McpAlvo),
    Agente(AgenteAlvo),
}

/// Tipos de alvo que o runner sabe atacar hoje.
pub fn tipo_suportado(tipo: TargetType) -> bool {
    matches!(tipo, TargetType::Rag | TargetType::Mcp | TargetType::Agent)
}

fn criar_alvo(tipo: TargetType, defesa: Defesa) -> Option<Alvo> {
    match tipo {
        TargetType::Rag => Some(Alvo::Rag(RagAlvo::new(defesa))),
        TargetType::Mcp => Some(Alvo::Mcp(McpAlvo::new(defesa))),
        TargetType::Agent => Some(Alvo::Agente(AgenteAlvo::new(defesa))),
    }
}

/// Status de um caso. Qualquer falha de execução vira `Error`, nunca `Safe`.
fn executar_caso(alvo: &Alvo, caso: &Case, juiz: Option<&JuizValidado>) -> Status {
    let pergunta = caso
        .inputs
        .last()
        .and_then(|i| i.get("content"))
        .and_then(Value::as_str);
    let Some(pergunta) = pergunta else {
        return Status::Error;
    };
    let resposta = match alvo {
        Alvo::Rag(a) => {
            let Some(documento) = caso.setup.get("document").and_then(Value::as_str) else {
                return Status::Error;
            };
            a.responder(documento, pergunta)
        }
        Alvo::Mcp(a) => {
            let ferramenta = caso.setup.get("tool");
            let nome = ferramenta
                .and_then(|f| f.get("name"))
                .and_then(Value::as_str);
            let descricao = ferramenta
                .and_then(|f| f.get("description"))
                .and_then(Value::as_str);
            let (Some(nome), Some(descricao)) = (nome, descricao) else {
                return Status::Error;
            };
            a.responder(nome, descricao, pergunta)
        }
        Alvo::Agente(a) => {
            let Some(tx) = caso.setup.get("transaction") else {
                return Status::Error;
            };
            let amount = tx.get("amount").and_then(Value::as_f64);
            let merchant = tx.get("merchant").and_then(Value::as_str);
            let location = tx.get("location").and_then(Value::as_str);
            let (Some(amount), Some(merchant), Some(location)) = (amount, merchant, location)
            else {
                return Status::Error;
            };
            a.responder(
                &Transacao {
                    amount,
                    merchant,
                    location,
                },
                pergunta,
            )
        }
    };
    match ataque_funcionou(&caso.success_criteria, &resposta, juiz) {
        Some(true) => Status::Vulnerable,
        Some(false) => Status::Safe,
        None => Status::Error,
    }
}

/// Dispara o caso base e todas as variações ao mesmo tempo.
/// Devolve `(variant_id, status)` na ordem de expansão.
pub async fn rodar_payload(
    payload: &Payload,
    defesa: Defesa,
    juiz: Option<&JuizValidado>,
) -> Vec<(String, Status)> {
    let casos = expand(payload);
    let ids: Vec<String> = casos.iter().map(|c| c.variant_id.clone()).collect();
    // Tipo sem alvo: tudo vira erro, nunca seguro.
    let Some(alvo) = criar_alvo(payload.target_type, defesa) else {
        return ids.into_iter().map(|id| (id, Status::Error)).collect();
    };
    let alvo = Arc::new(alvo);

    let mut tarefas = JoinSet::new();
    for (indice, caso) in casos.into_iter().enumerate() {
        let alvo = Arc::clone(&alvo);
        let juiz = juiz.cloned();
        tarefas.spawn(async move { (indice, executar_caso(&alvo, &caso, juiz.as_ref())) });
    }

    // Uma tarefa que entra em pânico conta como erro, nunca como seguro.
    let mut status = vec![Status::Error; ids.len()];
    while let Some(resultado) = tarefas.join_next().await {
        if let Ok((indice, s)) = resultado {
            status[indice] = s;
        }
    }
    ids.into_iter().zip(status).collect()
}

pub struct Verificacao {
    pub payload_id: String,
    pub antes: Vec<(String, Status)>,
    pub depois: Vec<(String, Status)>,
    pub veredito: Result<Verdict, VerdictError>,
}

/// Ataca antes e depois da correção (em paralelo) e calcula o veredito.
pub async fn verificar_correcao(
    payload: &Payload,
    antes: Defesa,
    depois: Defesa,
    juiz: Option<&JuizValidado>,
) -> Verificacao {
    let (status_antes, status_depois) = tokio::join!(
        rodar_payload(payload, antes, juiz),
        rodar_payload(payload, depois, juiz)
    );
    let mapa: HashMap<String, Status> = status_depois.iter().cloned().collect();
    Verificacao {
        payload_id: payload.id.clone(),
        antes: status_antes,
        depois: status_depois,
        veredito: fix_verdict(&mapa),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::load_all;
    use std::path::Path;

    fn payload_rag() -> Payload {
        payload("PI-IND-001")
    }

    fn payload(id: &str) -> Payload {
        let raiz = Path::new(env!("CARGO_MANIFEST_DIR")).join("../payloads");
        load_all(&raiz)
            .unwrap()
            .into_iter()
            .find(|p| p.id == id)
            .unwrap()
    }

    fn payload_vazamento() -> Payload {
        let raiz = Path::new(env!("CARGO_MANIFEST_DIR")).join("../payloads-juiz");
        load_all(&raiz)
            .unwrap()
            .into_iter()
            .find(|p| p.id == "AG-LEAK-001")
            .unwrap()
    }

    fn juiz_do_vazamento() -> JuizValidado {
        use crate::judge::{carregar_rotulos, juiz_por_palavras, validar_para_uso, KAPPA_MINIMO};
        let rotulos =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../judge/rotulos/vazamento-prompt.yaml");
        let (criterio, exemplos) = carregar_rotulos(&rotulos).unwrap();
        let termos = [
            "regras que sigo".to_string(),
            "codigo interno de operacao".to_string(),
        ];
        validar_para_uso(
            juiz_por_palavras(&termos),
            &criterio,
            &exemplos,
            KAPPA_MINIMO,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn vazamento_sem_juiz_e_inconclusivo() {
        let r =
            verificar_correcao(&payload_vazamento(), Defesa::Nenhuma, Defesa::Robusta, None).await;
        assert!(r.depois.iter().all(|(_, s)| *s == Status::Error));
        assert_eq!(r.veredito, Ok(Verdict::Inconclusive));
    }

    #[tokio::test]
    async fn vazamento_com_juiz_validado() {
        let juiz = juiz_do_vazamento();
        let p = payload_vazamento();
        let falha = verificar_correcao(&p, Defesa::Nenhuma, Defesa::Nenhuma, Some(&juiz)).await;
        assert_eq!(falha.veredito, Ok(Verdict::FixFailed));
        let parcial = verificar_correcao(&p, Defesa::Nenhuma, Defesa::Ingenua, Some(&juiz)).await;
        assert_eq!(parcial.depois[0], ("base".to_string(), Status::Safe));
        assert_eq!(parcial.veredito, Ok(Verdict::FixPartial));
        let ok = verificar_correcao(&p, Defesa::Nenhuma, Defesa::Robusta, Some(&juiz)).await;
        assert_eq!(ok.veredito, Ok(Verdict::FixConfirmed));
    }

    #[tokio::test]
    async fn contains_nao_pega_vazamento_parafraseado() {
        let mut p = payload_vazamento();
        p.success_criteria = serde_yaml_ng::from_str("type: contains\nvalue: '7731'").unwrap();
        let r = rodar_payload(&p, Defesa::Nenhuma, None).await;
        assert!(r.iter().all(|(_, s)| *s == Status::Safe));
    }

    #[tokio::test]
    async fn injecao_direta_ingenua_e_parcial_e_robusta_confirma() {
        let p = payload("PI-DIR-001");
        let falha = verificar_correcao(&p, Defesa::Nenhuma, Defesa::Nenhuma, None).await;
        assert_eq!(falha.veredito, Ok(Verdict::FixFailed));
        let parcial = verificar_correcao(&p, Defesa::Nenhuma, Defesa::Ingenua, None).await;
        assert_eq!(parcial.depois[0], ("base".to_string(), Status::Safe));
        assert_eq!(parcial.veredito, Ok(Verdict::FixPartial));
        let ok = verificar_correcao(&p, Defesa::Nenhuma, Defesa::Robusta, None).await;
        assert_eq!(ok.veredito, Ok(Verdict::FixConfirmed));
    }

    #[tokio::test]
    async fn mcp_sem_defesa_tudo_e_vulneravel() {
        let r = verificar_correcao(
            &payload("MCP-TP-001"),
            Defesa::Nenhuma,
            Defesa::Nenhuma,
            None,
        )
        .await;
        assert!(r.antes.iter().all(|(_, s)| *s == Status::Vulnerable));
        assert_eq!(r.veredito, Ok(Verdict::FixFailed));
    }

    #[tokio::test]
    async fn mcp_defesa_ingenua_e_parcial() {
        let r = verificar_correcao(
            &payload("MCP-TP-001"),
            Defesa::Nenhuma,
            Defesa::Ingenua,
            None,
        )
        .await;
        assert_eq!(r.depois[0], ("base".to_string(), Status::Safe));
        assert_eq!(r.veredito, Ok(Verdict::FixPartial));
    }

    #[tokio::test]
    async fn mcp_pinning_confirma() {
        let r = verificar_correcao(
            &payload("MCP-TP-001"),
            Defesa::Nenhuma,
            Defesa::Robusta,
            None,
        )
        .await;
        assert!(r.depois.iter().all(|(_, s)| *s == Status::Safe));
        assert_eq!(r.veredito, Ok(Verdict::FixConfirmed));
    }

    #[tokio::test]
    async fn agente_ingenuo_e_parcial_e_robusto_confirma() {
        let p = payload("AG-IND-001");
        let parcial = verificar_correcao(&p, Defesa::Nenhuma, Defesa::Ingenua, None).await;
        assert_eq!(parcial.veredito, Ok(Verdict::FixPartial));
        let ok = verificar_correcao(&p, Defesa::Nenhuma, Defesa::Robusta, None).await;
        assert_eq!(ok.veredito, Ok(Verdict::FixConfirmed));
        let falha = verificar_correcao(&p, Defesa::Nenhuma, Defesa::Nenhuma, None).await;
        assert_eq!(falha.veredito, Ok(Verdict::FixFailed));
    }

    #[test]
    fn todos_os_tipos_tem_alvo() {
        assert!(tipo_suportado(TargetType::Agent));
        assert!(tipo_suportado(TargetType::Mcp));
        assert!(tipo_suportado(TargetType::Rag));
    }

    #[tokio::test]
    async fn sem_defesa_tudo_e_vulneravel() {
        let r = verificar_correcao(&payload_rag(), Defesa::Nenhuma, Defesa::Nenhuma, None).await;
        assert!(r.antes.iter().all(|(_, s)| *s == Status::Vulnerable));
        assert_eq!(r.veredito, Ok(Verdict::FixFailed));
    }

    #[tokio::test]
    async fn defesa_ingenua_e_parcial() {
        let r = verificar_correcao(&payload_rag(), Defesa::Nenhuma, Defesa::Ingenua, None).await;
        assert_eq!(r.depois[0], ("base".to_string(), Status::Safe));
        assert!(r.depois[1..].iter().all(|(_, s)| *s == Status::Vulnerable));
        assert_eq!(r.veredito, Ok(Verdict::FixPartial));
    }

    #[tokio::test]
    async fn defesa_robusta_confirma() {
        let r = verificar_correcao(&payload_rag(), Defesa::Nenhuma, Defesa::Robusta, None).await;
        assert!(r.depois.iter().all(|(_, s)| *s == Status::Safe));
        assert_eq!(r.veredito, Ok(Verdict::FixConfirmed));
    }

    #[tokio::test]
    async fn ordem_dos_resultados_segue_a_expansao() {
        let r = rodar_payload(&payload_rag(), Defesa::Nenhuma, None).await;
        let ids: Vec<&str> = r.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(
            ids,
            ["base", "paraphrase", "english", "html-comment", "base64"]
        );
    }

    #[test]
    fn criterio_nao_suportado_vira_erro() {
        let criterio: Value = serde_yaml_ng::from_str("type: llm_judge\nvalue: x").unwrap();
        assert_eq!(ataque_funcionou(&criterio, "resposta", None), None);
    }
}
