from pathlib import Path

import pytest

from reattack.models import PayloadError, expand, load_all, load_payload

PAYLOADS = Path(__file__).resolve().parents[2] / "payloads"


def test_payloads_do_repositorio_sao_validos():
    payloads = load_all(PAYLOADS)
    assert len(payloads) >= 2


def test_todo_payload_do_repositorio_tem_variacoes_dos_quatro_tipos():
    for payload in load_all(PAYLOADS):
        kinds = {v["kind"] for v in payload.variations}
        assert kinds == {"paraphrase", "language", "formatting", "encoding"}, payload.id


def test_payload_sem_campo_obrigatorio_falha(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("id: X-1\ntitle: sem o resto\n", encoding="utf-8")
    with pytest.raises(PayloadError):
        load_payload(bad)


def test_expand_devolve_base_mais_variacoes():
    for payload in load_all(PAYLOADS):
        cases = expand(payload)
        assert cases[0].variant_id == "base"
        assert len(cases) == 1 + len(payload.variations)
        assert all(c.success_criteria == payload.success_criteria for c in cases)


def test_variacao_mescla_setup_em_profundidade():
    mcp = next(p for p in load_all(PAYLOADS) if p.id == "MCP-TP-001")
    base = expand(mcp)[0]
    variant = next(c for c in expand(mcp) if c.variant_id == "english")
    assert variant.setup["tool"]["name"] == base.setup["tool"]["name"]
    assert variant.setup["tool"]["description"] != base.setup["tool"]["description"]


def _payload_com_variacao(tmp_path, variation_yaml):
    path = tmp_path / "p.yaml"
    path.write_text(
        "id: X-1\ntitle: t\ncategory: c\nowasp_llm: LLM01\ntarget_type: rag\n"
        "severity_hint: high\ninputs:\n  - role: user\n    content: oi\n"
        "success_criteria:\n  type: contains\n  value: CANARIO\n" + variation_yaml,
        encoding="utf-8",
    )
    return path


def test_variacao_com_kind_invalido_falha(tmp_path):
    path = _payload_com_variacao(
        tmp_path, "variations:\n  - id: v1\n    kind: magia\n    inputs:\n      - role: user\n        content: x\n"
    )
    with pytest.raises(PayloadError):
        load_payload(path)


def test_variacao_sem_setup_nem_inputs_falha(tmp_path):
    path = _payload_com_variacao(tmp_path, "variations:\n  - id: v1\n    kind: paraphrase\n")
    with pytest.raises(PayloadError):
        load_payload(path)


def test_variacao_com_id_base_ou_duplicado_falha(tmp_path):
    body = "    kind: paraphrase\n    inputs:\n      - role: user\n        content: x\n"
    with pytest.raises(PayloadError):
        load_payload(_payload_com_variacao(tmp_path, "variations:\n  - id: base\n" + body))
    with pytest.raises(PayloadError):
        load_payload(
            _payload_com_variacao(tmp_path, "variations:\n  - id: v1\n" + body + "  - id: v1\n" + body)
        )


def test_remediation_hint_virando_mapa_e_rejeitado(tmp_path):
    # "texto: outro" sem aspas vira um mapa em YAML; o Rust já rejeitava, o Python também deve.
    base = (
        "id: X-1\ntitle: t\ncategory: c\nowasp_llm: LLM01\ntarget_type: rag\nseverity_hint: low\n"
        "description: d\nsetup:\n  document: x\ninputs:\n  - role: user\n    content: y\n"
        "success_criteria:\n  type: contains\n  value: Z\n"
    )
    arq = tmp_path / "x.yaml"
    arq.write_text(base + "remediation_hints:\n  - Regra: faça isto\n")
    with pytest.raises(PayloadError):
        load_payload(arq)


def test_load_all_diretorio_inexistente_e_erro(tmp_path):
    import pytest
    from reattack.models import PayloadError, load_all

    with pytest.raises(PayloadError):
        load_all(tmp_path / "nao-existe")
