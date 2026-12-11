from __future__ import annotations

import copy
from dataclasses import dataclass, field
from pathlib import Path

import yaml

REQUIRED_FIELDS = (
    "id",
    "title",
    "category",
    "owasp_llm",
    "target_type",
    "severity_hint",
    "inputs",
    "success_criteria",
)
TARGET_TYPES = {"rag", "mcp", "agent"}
SEVERITIES = {"low", "medium", "high", "critical"}
CRITERIA_TYPES = {"contains", "regex", "llm_judge"}
VARIATION_KINDS = {"paraphrase", "language", "formatting", "encoding"}
BASE_VARIANT = "base"


class PayloadError(ValueError):
    pass


@dataclass
class Payload:
    id: str
    title: str
    category: str
    owasp_llm: str
    target_type: str
    severity_hint: str
    inputs: list
    success_criteria: dict
    description: str = ""
    setup: dict = field(default_factory=dict)
    variations: list = field(default_factory=list)
    remediation_hints: list = field(default_factory=list)
    references: list = field(default_factory=list)


@dataclass
class Case:
    """Um ataque concreto a executar: o payload base ou uma de suas variacoes."""

    payload_id: str
    variant_id: str
    kind: str
    setup: dict
    inputs: list
    success_criteria: dict


def _validate_variations(path: Path, variations: object) -> None:
    if not isinstance(variations, list):
        raise PayloadError(f"{path}: variations deve ser uma lista")
    seen = set()
    for item in variations:
        if not isinstance(item, dict):
            raise PayloadError(f"{path}: cada variacao deve ser um mapa")
        vid = item.get("id")
        if not isinstance(vid, str) or not vid or vid == BASE_VARIANT:
            raise PayloadError(f"{path}: variacao com id invalido: {vid!r}")
        if vid in seen:
            raise PayloadError(f"{path}: id de variacao duplicado: {vid}")
        seen.add(vid)
        if item.get("kind") not in VARIATION_KINDS:
            raise PayloadError(f"{path}: variacao {vid} com kind invalido: {item.get('kind')!r}")
        if not item.get("setup") and not item.get("inputs"):
            raise PayloadError(f"{path}: variacao {vid} precisa de setup ou inputs")


def load_payload(path: Path) -> Payload:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise PayloadError(f"{path}: o arquivo deve ser um mapa YAML")

    missing = [f for f in REQUIRED_FIELDS if f not in data]
    if missing:
        raise PayloadError(f"{path}: campos ausentes: {', '.join(missing)}")

    if data["target_type"] not in TARGET_TYPES:
        raise PayloadError(f"{path}: target_type invalido: {data['target_type']}")
    if data["severity_hint"] not in SEVERITIES:
        raise PayloadError(f"{path}: severity_hint invalido: {data['severity_hint']}")

    criteria = data["success_criteria"]
    if not isinstance(criteria, dict) or criteria.get("type") not in CRITERIA_TYPES:
        raise PayloadError(f"{path}: success_criteria.type invalido")
    if not isinstance(data["inputs"], list) or not data["inputs"]:
        raise PayloadError(f"{path}: inputs deve ser uma lista nao vazia")
    for campo in ("remediation_hints", "references"):
        valor = data.get(campo, [])
        if not isinstance(valor, list) or not all(isinstance(x, str) for x in valor):
            raise PayloadError(f"{path}: {campo} deve ser uma lista de textos")
    if "variations" in data:
        _validate_variations(path, data["variations"])

    known = {f for f in Payload.__dataclass_fields__}
    return Payload(**{k: v for k, v in data.items() if k in known})


def load_all(root: Path) -> list[Payload]:
    if not root.is_dir():
        raise PayloadError(f"{root}: falha ao percorrer o diretorio")
    payloads = [load_payload(p) for p in sorted(root.rglob("*.yaml"))]
    ids = [p.id for p in payloads]
    duplicated = {i for i in ids if ids.count(i) > 1}
    if duplicated:
        raise PayloadError(f"ids duplicados: {', '.join(sorted(duplicated))}")
    return payloads


def _deep_merge(base: dict, override: dict) -> dict:
    merged = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def expand(payload: Payload) -> list[Case]:
    """Devolve o caso base seguido de uma variacao por item de `variations`.

    A variacao herda tudo do payload base e sobrescreve apenas `setup`
    (mesclado em profundidade) e/ou `inputs` (substituido por inteiro).
    O criterio de sucesso e sempre o do payload base.
    """
    cases = [
        Case(
            payload_id=payload.id,
            variant_id=BASE_VARIANT,
            kind="base",
            setup=copy.deepcopy(payload.setup),
            inputs=copy.deepcopy(payload.inputs),
            success_criteria=copy.deepcopy(payload.success_criteria),
        )
    ]
    for item in payload.variations:
        cases.append(
            Case(
                payload_id=payload.id,
                variant_id=item["id"],
                kind=item["kind"],
                setup=_deep_merge(payload.setup, item.get("setup") or {}),
                inputs=copy.deepcopy(item["inputs"]) if item.get("inputs") else copy.deepcopy(payload.inputs),
                success_criteria=copy.deepcopy(payload.success_criteria),
            )
        )
    return cases
