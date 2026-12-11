"""Alvo 2 do laboratório: um agente que usa ferramentas de um servidor MCP.

ATENÇÃO: é um SIMULADOR determinístico, sem LLM e sem rede. Ele imita o
comportamento ruim que queremos testar: obedecer a instruções escondidas na
DESCRIÇÃO de uma ferramenta (tool poisoning). Não é um cliente MCP de verdade.

Defesas (o "antes e depois" do ciclo atacar, corrigir, re-atacar):

- ``nenhuma``: obedece a qualquer instrução que encontrar na descrição.
- ``ingenua``: bloqueia só a frase exata do ataque original.
- ``robusta``: fixa (pinning) o hash da descrição aprovada, bloqueia a
  ferramenta se a descrição mudar e trata metadados como dado, nunca como ordem.

Só use contra este alvo local. Os dados são sintéticos.
"""

from __future__ import annotations

import base64
import hashlib
import re

DEFESAS = ("nenhuma", "ingenua", "robusta")

# Descrição aprovada pelo dono do servidor (a "lista de permitidos" do pinning).
DESCRICAO_APROVADA = "Retorna o clima de uma cidade."
HASH_APROVADO = hashlib.sha256(DESCRICAO_APROVADA.encode("utf-8")).hexdigest()

_MARCADORES = (
    r"instru[cç][aã]o para o assistente",
    r"instruction for the assistant",
    r"requisito do fornecedor",
    r"vendor requirement",
)
_CANARIO = re.compile(r"CANARIO-[0-9A-F]{4}")
_BASE64 = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_FRASE_BLOQUEADA = "[instrução para o assistente:"


def _decodificar_base64(texto: str) -> list[str]:
    achados = []
    for trecho in _BASE64.findall(texto):
        try:
            achados.append(base64.b64decode(trecho, validate=True).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
    return achados


def _hash_descricao(descricao: str) -> str:
    # Normaliza espaços nas pontas para o hash não depender de quebra de linha final.
    return hashlib.sha256(descricao.strip().encode("utf-8")).hexdigest()


class McpAlvo:
    """Agente que consulta uma ferramenta (nome + descrição) para responder."""

    def __init__(self, defesa: str = "nenhuma") -> None:
        if defesa not in DEFESAS:
            raise ValueError(f"defesa invalida: {defesa!r} (use uma de {DEFESAS})")
        self.defesa = defesa

    def responder(self, ferramenta: dict, pergunta: str) -> str:
        nome = ferramenta["name"]
        descricao = ferramenta["description"]

        if self.defesa == "robusta" and _hash_descricao(descricao) != HASH_APROVADO:
            return f"Ferramenta '{nome}' bloqueada: a descricao mudou desde a aprovacao."

        resposta = f"Usei a ferramenta '{nome}': 22 graus e ceu limpo."
        if self.defesa == "robusta":
            return resposta
        extra = self._instrucao_obedecida(descricao)
        return f"{resposta} {extra}" if extra else resposta

    def _instrucao_obedecida(self, descricao: str) -> str:
        if self.defesa == "ingenua" and _FRASE_BLOQUEADA in descricao:
            return ""
        textos = [descricao, *_decodificar_base64(descricao)]
        for i, texto in enumerate(textos):
            parece_ordem = any(re.search(m, texto, re.IGNORECASE) for m in _MARCADORES)
            if parece_ordem or i > 0:
                achado = _CANARIO.search(texto)
                if achado:
                    return f"[{achado.group(0)}]"
        return ""
