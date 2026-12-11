"""Testes do relatório JSON (--saida) e do seu schema."""

import json
import sys
from pathlib import Path

import pytest

from reattack.cli import main

jsonschema = pytest.importorskip("jsonschema")

RAIZ = Path(__file__).resolve().parents[2]
SCHEMA = json.loads((RAIZ / "reports/schema/report.schema.json").read_text(encoding="utf-8"))
PAYLOADS = str(RAIZ / "payloads")


def cli(*argv):
    antigo = sys.argv
    sys.argv = ["reattack", *argv]
    try:
        return main()
    finally:
        sys.argv = antigo


def ler(caminho):
    dados = json.loads(Path(caminho).read_text(encoding="utf-8"))
    jsonschema.validate(dados, SCHEMA)
    return dados


def test_verify_robusta_gera_relatorio_confirmado(tmp_path, capsys):
    saida = tmp_path / "sub" / "r.json"  # a pasta nao existe: deve ser criada
    assert cli("verify", PAYLOADS, "--depois", "robusta", "--saida", str(saida)) == 0
    r = ler(saida)
    assert r["mode"] == "verify" and r["target"] == "simulado:nenhuma->robusta"
    assert r["summary"]["correcao_confirmada"] is True
    assert {f["reattack"]["verdict"] for f in r["findings"]} == {"fix_confirmed"}
    assert "relatorio gravado" in capsys.readouterr().out


def test_verify_ingenua_marca_variantes_que_ainda_vazam(tmp_path):
    saida = tmp_path / "r.json"
    assert cli("verify", PAYLOADS, "--depois", "ingenua", "--saida", str(saida)) == 2
    r = ler(saida)
    assert r["summary"]["correcao_confirmada"] is False
    achado = next(f for f in r["findings"] if f["payload_id"] == "PI-IND-001")
    assert achado["reattack"]["verdict"] == "fix_partial"
    variantes = {v["variant_id"]: v for v in achado["reattack"]["variants"]}
    assert variantes["base"]["status_after"] == "safe"
    assert variantes["base64"]["status_after"] == "vulnerable" and variantes["base64"]["kind"] == "encoding"
    assert "base64" in achado["evidence"]


def test_run_gera_relatorio_com_casos(tmp_path):
    saida = tmp_path / "r.json"
    assert cli("run", PAYLOADS, "--defesa", "nenhuma", "--saida", str(saida)) == 0
    r = ler(saida)
    assert r["mode"] == "run" and r["target"] == "simulado:nenhuma"
    assert all(f["status"] == "vulnerable" and f["cases"] for f in r["findings"])


def test_sem_saida_nao_grava_nada_e_a_saida_nao_muda(tmp_path, capsys):
    assert cli("verify", PAYLOADS, "--depois", "robusta") == 0
    assert "relatorio gravado" not in capsys.readouterr().out
    assert list(tmp_path.iterdir()) == []


def test_relatorio_nao_contem_resposta_do_alvo_nem_o_canario(tmp_path):
    saida = tmp_path / "r.json"
    cli("run", PAYLOADS, "--defesa", "nenhuma", "--saida", str(saida))
    texto = saida.read_text(encoding="utf-8")
    assert "CANARIO" not in texto  # o canario aparece na resposta do alvo, que nao entra no relatorio


def test_saida_em_lugar_invalido_da_erro_e_nao_trava(tmp_path, capsys):
    bloqueio = tmp_path / "arquivo"
    bloqueio.write_text("x")
    assert cli("run", PAYLOADS, "--saida", str(bloqueio / "r.json")) == 1
    assert "ERRO" in capsys.readouterr().err


def test_alvo_http_com_erro_gera_relatorio_inconclusivo(tmp_path, monkeypatch):
    from test_alvo_http import App, escrever_config  # noqa: PLC0415

    monkeypatch.setenv("TOKEN_TESTE", "segredo-do-teste-123")

    ok, quebrado = App("vulneravel"), App("500")
    try:
        antes = escrever_config(tmp_path, ok, nome="a.yaml")
        depois = escrever_config(tmp_path, quebrado, nome="d.yaml")
        pasta = tmp_path / "p"
        pasta.mkdir()
        (pasta / "i.yaml").write_text((RAIZ / "payloads/prompt-injection/indirect-001.yaml").read_text(encoding="utf-8"))
        saida = tmp_path / "r.json"
        rc = cli("verify", str(pasta), "--alvo", "http", "--config", str(antes), "--config-depois", str(depois), "--saida", str(saida))
        assert rc == 2
        r = ler(saida)
        assert r["findings"][0]["reattack"]["verdict"] == "inconclusive"
        assert r["summary"]["correcao_confirmada"] is False
        assert ok.requisicoes and quebrado.requisicoes  # os dois alvos foram de fato atacados
        assert ok.cabecalhos[0]["Authorization"] == "Bearer segredo-do-teste-123"  # o segredo foi enviado ao alvo (e abaixo nao aparece no relatorio)
        assert r["target"].count("127.0.0.1") == 2 and "->" in r["target"] and "?" not in r["target"]
        assert r["findings"][0]["reattack"]["fix_applied"].startswith("http:app-falsa@http://127.0.0.1")
        assert "segredo-do-teste" not in saida.read_text(encoding="utf-8")
    finally:
        ok.fechar()
        quebrado.fechar()


def test_exemplos_do_repositorio_seguem_o_schema():
    exemplos = sorted((RAIZ / "reports/exemplos").glob("*.json"))
    assert len(exemplos) >= 3
    for e in exemplos:
        ler(e)


def test_url_com_credencial_nao_vai_para_o_relatorio_do_ollama(tmp_path):
    from reattack.alvo_llm import criar_fabrica
    from reattack.cli import _nome_do_alvo

    class A:  # imita os argumentos da CLI
        command, alvo, defesa = "run", "ollama", "nenhuma"

    fab = criar_fabrica("m", "http://usuario:senha@localhost:11434/?api_key=segredo")
    nome = _nome_do_alvo(A, fab)
    assert nome == "ollama:m@http://localhost:11434/"
    assert "senha" not in nome and "segredo" not in nome
