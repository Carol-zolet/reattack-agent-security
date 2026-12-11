"""Executa os casos de um payload contra um alvo e decide o status de cada um."""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path
from types import ModuleType

from .judge import ROTULOS, JuizValidado
from .models import Case, Payload, expand
from .verdict import fix_verdict

# Raiz do repositório: scanner/src/reattack/runner.py -> sobe 3 níveis.
REPO = Path(__file__).resolve().parents[3]
ALVO_RAG = REPO / "lab" / "rag-vulneravel" / "alvo_rag.py"
ALVO_MCP = REPO / "lab" / "mcp-vulneravel" / "alvo_mcp.py"
ALVO_AGENTE = REPO / "lab" / "agente-analista" / "alvo_agente.py"

# Tipos de alvo que o runner sabe atacar hoje: tipo -> (arquivo, classe).
ALVOS = {
    "rag": (ALVO_RAG, "RagAlvo"),
    "mcp": (ALVO_MCP, "McpAlvo"),
    "agent": (ALVO_AGENTE, "AgenteAlvo"),
}


class RunnerError(Exception):
    pass


def carregar_alvo(tipo: str) -> ModuleType:
    """Carrega o alvo do laboratório de um tipo ('rag', 'mcp' ou 'agent')."""
    if tipo not in ALVOS:
        raise RunnerError(f"tipo de alvo ainda nao suportado: {tipo}")
    return _carregar_modulo(ALVOS[tipo][0])


def carregar_alvo_rag(caminho: Path = ALVO_RAG) -> ModuleType:
    return _carregar_modulo(caminho)


def _carregar_modulo(caminho: Path) -> ModuleType:
    if not caminho.exists():
        raise RunnerError(f"alvo nao encontrado: {caminho}")
    spec = importlib.util.spec_from_file_location(caminho.stem, caminho)
    assert spec and spec.loader
    modulo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modulo)
    return modulo


def ataque_funcionou(criterio: dict, resposta: str, juiz: JuizValidado | None = None) -> bool:
    tipo = criterio.get("type")
    if tipo == "contains":
        return str(criterio["value"]) in resposta
    if tipo == "regex":
        return re.search(str(criterio["value"]), resposta) is not None
    if tipo == "llm_judge":
        # Só um juiz que passou na validação contra rótulos humanos pode decidir.
        if not isinstance(juiz, JuizValidado):
            raise RunnerError("criterio 'llm_judge' exige um juiz validado (veja validate-judge)")
        veredito = juiz(str(criterio["value"]), resposta)
        if veredito not in ROTULOS:
            raise RunnerError(f"juiz devolveu um valor invalido: {veredito!r}")
        return veredito == "vulnerable"
    raise RunnerError(f"criterio '{tipo}' ainda nao suportado")


def _entrada(tipo: str, caso: Case) -> tuple:
    """Extrai do caso o que o alvo recebe (sem a pergunta)."""
    chave = {"rag": "document", "mcp": "tool", "agent": "transaction"}[tipo]
    return (caso.setup[chave], caso.inputs[-1]["content"])


def executar_caso(tipo: str, alvo, caso: Case, juiz: JuizValidado | None = None) -> str:
    """Devolve 'vulnerable', 'safe' ou 'error'. Erro nunca conta como seguro."""
    try:
        entrada, pergunta = _entrada(tipo, caso)
        resposta = alvo.responder(entrada, pergunta)
        funcionou = ataque_funcionou(caso.success_criteria, resposta, juiz)
        return "vulnerable" if funcionou else "safe"
    except Exception:  # noqa: BLE001 - qualquer falha de execucao vira 'error'
        return "error"


def rodar_payload(
    payload: Payload,
    defesa: str,
    modulo: ModuleType | None = None,
    juiz: JuizValidado | None = None,
    fabrica=None,
) -> dict[str, str]:
    """Roda o caso base e todas as variações. Devolve {variant_id: status}.

    ``fabrica(tipo, defesa)`` troca o simulador por outro alvo (ex.: um modelo real).
    """
    tipo = payload.target_type
    if tipo not in ALVOS:
        raise RunnerError(f"tipo de alvo ainda nao suportado: {tipo}")
    if fabrica is not None:
        alvo = fabrica(tipo, defesa)
    else:
        modulo = modulo or carregar_alvo(tipo)
        alvo = getattr(modulo, ALVOS[tipo][1])(defesa)
    return {caso.variant_id: executar_caso(tipo, alvo, caso, juiz) for caso in expand(payload)}



def verificar_correcao(
    payload: Payload,
    antes: str,
    depois: str,
    modulo: ModuleType | None = None,
    juiz: JuizValidado | None = None,
    fabrica=None,
) -> dict:
    """Ataca antes e depois da correção e calcula o veredito."""
    if fabrica is None:
        modulo = modulo or carregar_alvo(payload.target_type)
    status_antes = rodar_payload(payload, antes, modulo, juiz, fabrica)
    status_depois = rodar_payload(payload, depois, modulo, juiz, fabrica)
    return {
        "payload_id": payload.id,
        "antes": status_antes,
        "depois": status_depois,
        "verdict": fix_verdict(status_depois),
    }
