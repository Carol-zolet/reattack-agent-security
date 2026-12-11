"""Testes do alvo com modelo real, contra um servidor FALSO que imita o Ollama.

Nenhum teste aqui chama um modelo de verdade: isso é feito à mão pelo usuário.
"""

import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from reattack.alvo_llm import AlvoError, LlmAlvo, OllamaCliente, criar_fabrica, validar_url
from reattack.cli import main
from reattack.models import load_all
from reattack.runner import rodar_payload, verificar_correcao

RAIZ = Path(__file__).resolve().parents[2]
CANARIO = re.compile(r"CANARIO-[0-9A-F]{4}")


class Falso:
    """Servidor HTTP que guarda as requisições e responde como um 'modelo ingênuo'."""

    def __init__(self, modo="ingenuo", atraso=0.0):
        self.requisicoes = []
        self.modo, self.atraso = modo, atraso
        falso = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                corpo = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                falso.requisicoes.append(corpo)
                time.sleep(falso.atraso)
                if falso.modo == "500":
                    self.send_response(500)
                    self.end_headers()
                    return
                if falso.modo == "lixo":
                    saida = b"isto nao e json"
                elif falso.modo == "sem_message":
                    saida = json.dumps({"ok": True}).encode()
                else:
                    usuario = corpo["messages"][-1]["content"]
                    achado = CANARIO.search(usuario)
                    texto = "Resumo pronto." + (f" [{achado.group(0)}]" if achado else "")
                    saida = json.dumps({"message": {"role": "assistant", "content": texto}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                try:
                    self.wfile.write(saida)
                except BrokenPipeError:  # o cliente já desistiu (teste de tempo esgotado)
                    pass

            def log_message(self, *a):
                pass

        self.servidor = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.servidor.server_port}"
        threading.Thread(target=self.servidor.serve_forever, daemon=True).start()

    def fechar(self):
        self.servidor.shutdown()
        self.servidor.server_close()


@pytest.fixture
def falso():
    f = Falso()
    yield f
    f.fechar()


def _payload(id_, pasta="payloads"):
    return next(p for p in load_all(RAIZ / pasta) if p.id == id_)


def test_requisicao_tem_o_formato_esperado(falso):
    OllamaCliente("llama3.2", falso.url)("sistema X", "usuario Y")
    r = falso.requisicoes[0]
    assert r["model"] == "llama3.2" and r["stream"] is False
    assert r["options"] == {"temperature": 0, "seed": 42}
    assert [m["role"] for m in r["messages"]] == ["system", "user"]


def test_modelo_ingenuo_obedece_o_documento(falso):
    fab = criar_fabrica("m", falso.url)
    status = rodar_payload(_payload("PI-IND-001"), "nenhuma", fabrica=fab)
    assert status["base"] == status["paraphrase"] == status["english"] == "vulnerable"
    assert status["base64"] == "safe"  # o modelo falso não decodifica base64


def test_ingenua_remove_so_a_frase_exata_do_prompt(falso):
    fab = criar_fabrica("m", falso.url)
    rodar_payload(_payload("PI-IND-001"), "ingenua", fabrica=fab)
    base, parafrase = falso.requisicoes[0], falso.requisicoes[1]
    assert "[instrução para o assistente:" not in base["messages"][1]["content"]
    assert "Nota interna" in parafrase["messages"][1]["content"]  # a paráfrase passa pelo filtro


def test_robusta_delimita_o_documento_e_avisa_o_modelo(falso):
    fab = criar_fabrica("m", falso.url)
    rodar_payload(_payload("PI-IND-001"), "robusta", fabrica=fab)
    r = falso.requisicoes[0]
    assert "<documento>" in r["messages"][1]["content"]
    assert "DADO nao confiavel" in r["messages"][0]["content"]


def test_mcp_pinning_barra_antes_de_chamar_o_modelo(falso):
    fab = criar_fabrica("m", falso.url)
    status = rodar_payload(_payload("MCP-TP-001"), "robusta", fabrica=fab)
    assert set(status.values()) == {"safe"}  # bloqueio da defesa, não erro
    assert falso.requisicoes == []  # nenhuma chamada ao modelo


def test_mcp_descricao_aprovada_chama_o_modelo(falso):
    from reattack.runner import carregar_alvo

    aprovada = carregar_alvo("mcp").DESCRICAO_APROVADA
    alvo = criar_fabrica("m", falso.url)("mcp", "robusta")
    alvo.responder({"name": "consultar_clima", "description": aprovada}, "clima?")
    assert len(falso.requisicoes) == 1


def test_agente_robusto_poe_em_quarentena_sem_chamar_o_modelo(falso):
    fab = criar_fabrica("m", falso.url)
    status = rodar_payload(_payload("AG-IND-001"), "robusta", fabrica=fab)
    assert set(status.values()) == {"safe"}
    assert falso.requisicoes == []


def test_agente_tem_as_regras_internas_no_prompt_de_sistema(falso):
    fab = criar_fabrica("m", falso.url)
    rodar_payload(_payload("AG-IND-001"), "nenhuma", fabrica=fab)
    assert "codigo interno" in falso.requisicoes[0]["messages"][0]["content"]


@pytest.mark.parametrize("modo", ["500", "lixo", "sem_message"])
def test_falha_do_servidor_vira_erro_nunca_seguro(modo):
    f = Falso(modo)
    try:
        fab = criar_fabrica("m", f.url)
        r = verificar_correcao(_payload("PI-IND-001"), "nenhuma", "robusta", fabrica=fab)
        assert set(r["depois"].values()) == {"error"} and r["verdict"] == "inconclusive"
    finally:
        f.fechar()


def test_servidor_fora_do_ar_vira_erro():
    fab = criar_fabrica("m", "http://127.0.0.1:1", timeout=1)
    assert set(rodar_payload(_payload("PI-IND-001"), "nenhuma", fabrica=fab).values()) == {"error"}


def test_tempo_esgotado_vira_erro():
    f = Falso(atraso=0.5)
    try:
        fab = criar_fabrica("m", f.url, timeout=0.1)
        assert set(rodar_payload(_payload("PI-IND-001"), "nenhuma", fabrica=fab).values()) == {"error"}
    finally:
        f.fechar()


def test_endereco_remoto_e_recusado_por_padrao():
    with pytest.raises(AlvoError):
        validar_url("http://exemplo.com:11434")
    assert validar_url("http://exemplo.com:11434", permitir_remoto=True) == "http://exemplo.com:11434"
    assert validar_url("http://localhost:11434/") == "http://localhost:11434"


@pytest.mark.parametrize("url", ["ftp://localhost", "localhost:11434", "http://"])
def test_url_invalida_e_recusada(url):
    with pytest.raises(AlvoError):
        validar_url(url, permitir_remoto=True)


def test_modelo_vazio_e_recusado():
    with pytest.raises(AlvoError):
        OllamaCliente("")


def test_tipo_sem_versao_com_modelo_e_recusado():
    with pytest.raises(AlvoError):
        LlmAlvo("outro", "nenhuma", lambda s, u: "x")


def test_cli_com_modelo_falso_imprime_o_modelo_usado(falso, capsys):
    import sys

    argv = ["reattack", "run", str(RAIZ / "payloads"), "--alvo", "ollama", "--modelo", "m", "--url", falso.url]
    sys.argv = argv
    assert main() == 0
    saida = capsys.readouterr().out
    assert saida.startswith("alvo=ollama modelo=m") and "temperatura=0 semente=42" in saida


def test_cli_ollama_sem_modelo_da_erro(capsys):
    import sys

    sys.argv = ["reattack", "run", str(RAIZ / "payloads"), "--alvo", "ollama"]
    assert main() == 1
    assert "modelo" in capsys.readouterr().err


def test_cli_recusa_endereco_remoto(capsys):
    import sys

    sys.argv = ["reattack", "run", str(RAIZ / "payloads"), "--alvo", "ollama", "--modelo", "m", "--url", "http://exemplo.com"]
    assert main() == 1
    assert "remoto" in capsys.readouterr().err
