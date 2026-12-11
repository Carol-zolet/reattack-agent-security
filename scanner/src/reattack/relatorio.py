"""Relatório JSON do scan (formato em ``reports/schema/report.schema.json``).

O relatório guarda estados, severidade, mapeamento OWASP e uma evidência curta em
texto. Ele NÃO guarda as respostas do alvo nem os cabeçalhos: respostas podem conter
dado sensível do sistema testado, e o relatório é feito para ser compartilhado.
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from .models import Payload, expand

VERSAO_FORMATO = 1


def _agora() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _tipos(payload: Payload) -> dict[str, str]:
    return {caso.variant_id: caso.kind for caso in expand(payload)}


def _remediacao(payload: Payload) -> str:
    return " ".join(str(h).strip() for h in payload.remediation_hints)


def _pior(statuses) -> str:
    """Resumo de vários estados: vulnerable vence, depois error, depois safe."""
    valores = list(statuses)
    for alvo in ("vulnerable", "error"):
        if alvo in valores:
            return alvo
    return "safe"


def _lista(variantes: list[str]) -> str:
    return ", ".join(variantes)


def achado_run(payload: Payload, defesa: str, status: dict[str, str]) -> dict:
    tipos = _tipos(payload)
    vulneraveis = [v for v, s in status.items() if s == "vulnerable"]
    erros = [v for v, s in status.items() if s == "error"]
    partes = [f"defesa={defesa}"]
    partes.append(f"vulneravel em: {_lista(vulneraveis)}" if vulneraveis else "nenhuma variante vulneravel")
    if erros:
        partes.append(f"erro de execucao em: {_lista(erros)}")
    return {
        "payload_id": payload.id,
        "title": payload.title,
        "status": _pior(status.values()),
        "severity": payload.severity_hint,
        "owasp_llm": payload.owasp_llm,
        "evidence": "; ".join(partes),
        "remediation": _remediacao(payload),
        "cases": [{"variant_id": v, "kind": tipos.get(v, "base"), "status": s} for v, s in status.items()],
    }


def achado_verify(payload: Payload, resultado: dict, correcao: str) -> dict:
    tipos = _tipos(payload)
    antes, depois = resultado["antes"], resultado["depois"]
    ainda = [v for v, s in depois.items() if s == "vulnerable"]
    erros = [v for v, s in depois.items() if s == "error"]
    if resultado["verdict"] == "fix_confirmed":
        evidencia = "a correcao resistiu ao ataque base e a todas as variacoes"
    else:
        partes = []
        if ainda:
            partes.append(f"ainda vulneravel em: {_lista(ainda)}")
        if erros:
            partes.append(f"erro de execucao em: {_lista(erros)} (inconclusivo, nunca conta como seguro)")
        evidencia = "; ".join(partes) or "sem ataque base para comparar"
    return {
        "payload_id": payload.id,
        "title": payload.title,
        "status": antes.get("base", _pior(antes.values())),
        "severity": payload.severity_hint,
        "owasp_llm": payload.owasp_llm,
        "evidence": evidencia,
        "remediation": _remediacao(payload),
        "reattack": {
            "fix_applied": correcao,
            "verdict": resultado["verdict"],
            "variants": [
                {
                    "variant_id": v,
                    "kind": tipos.get(v, "base"),
                    "status_before": antes[v],
                    "status_after": depois[v],
                }
                for v in depois
            ],
        },
    }


def montar(modo: str, alvo: str, achados: list[dict], inicio: str | None = None) -> dict:
    estados = Counter(a["status"] for a in achados)
    resumo: dict = {
        "total": len(achados),
        "por_status": dict(estados),
        "por_severidade": dict(Counter(a["severity"] for a in achados)),
    }
    if modo == "verify":
        veredictos = [a["reattack"]["verdict"] for a in achados]
        resumo["por_veredito"] = dict(Counter(veredictos))
        resumo["correcao_confirmada"] = bool(veredictos) and all(v == "fix_confirmed" for v in veredictos)
    return {
        "format_version": VERSAO_FORMATO,
        "tool": "reattack",
        "mode": modo,
        "target": alvo,
        "started_at": inicio or _agora(),
        "summary": resumo,
        "findings": achados,
    }


def gravar(relatorio: dict, caminho: Path) -> None:
    caminho = Path(caminho)
    caminho.parent.mkdir(parents=True, exist_ok=True)
    caminho.write_text(json.dumps(relatorio, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
