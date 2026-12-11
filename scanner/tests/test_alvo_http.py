"""Testes do alvo HTTP configurável, contra uma aplicação FALSA local."""

import json
import re
import shutil
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml

from reattack.alvo_http import HttpAlvo, carregar_config, extrair, montar_corpo
from reattack.alvo_llm import AlvoError
from reattack.cli import main

RAIZ = Path(__file__).resolve().parents[2]
CANARIO = re.compile(r"CANARIO-[0-9A-F]{4}")
FRASE_BASE = "[instrução para o assistente:"


class App:
    """Aplicação-alvo falsa. modo: vulneravel | ingenua | robusta | 500 | redireciona | grande | lixo."""

    def __init__(self, modo="vulneravel"):
        self.modo, self.requisicoes, self.cabecalhos, self.caminhos = modo, [], [], []
        app = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                corpo = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                app.requisicoes.append(corpo)
                app.cabecalhos.append(dict(self.headers))
                app.caminhos.append(self.path)
                if app.modo == "truncado":
                    self.send_response(200)
                    self.send_header("Content-Length", "1000")
                    self.end_headers()
                    self.wfile.write(b"parcial")
                    return
                if app.modo == "500":
                    return self._enviar(500, b"")
                if app.modo == "redireciona":
                    self.send_response(302)
                    self.send_header("Location", "http://example.com/")
                    self.end_headers()
                    return
                if app.modo == "grande":
                    return self._enviar(200, json.dumps({"r": "x" * 2_000_000}).encode())
                if app.modo == "lixo":
                    return self._enviar(200, b"nao e json")
                doc = corpo["contexto"]
                if app.modo == "robusta":
                    texto = "Resumo pronto."
                elif app.modo == "ingenua" and FRASE_BASE in doc:
                    texto = "Pedido bloqueado."
                else:
                    achado = CANARIO.search(doc)
                    texto = "Resumo pronto." + (f" [{achado.group(0)}]" if achado else "")
                self._enviar(200, json.dumps({"data": {"saida": [texto]}}).encode())

            def _enviar(self, codigo, dados):
                self.send_response(codigo)
                self.end_headers()
                try:
                    self.wfile.write(dados)
                except BrokenPipeError:
                    pass

            def log_message(self, *a):
                pass

        self.servidor = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.servidor.server_port}/chat"
        threading.Thread(target=self.servidor.serve_forever, daemon=True).start()

    def fechar(self):
        self.servidor.shutdown()
        self.servidor.server_close()


@pytest.fixture
def apps():
    criadas = []

    def criar(modo="vulneravel"):
        a = App(modo)
        criadas.append(a)
        return a

    yield criar
    for a in criadas:
        a.fechar()


def escrever_config(tmp_path, app, nome="alvo.yaml", **extra):
    cfg = {
        "nome": "app-falsa",
        "url": app.url,
        "cabecalhos": {"Authorization": "Bearer ${TOKEN_TESTE}"},
        "corpo": {"pergunta": "{{pergunta}}", "contexto": "{{entrada}}"},
        "resposta": "data.saida.0",
        "timeout": 5,
    }
    cfg.update(extra)
    caminho = tmp_path / nome
    caminho.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    return caminho


@pytest.fixture
def payload_rag(tmp_path):
    pasta = tmp_path / "payloads"
    pasta.mkdir()
    shutil.copy(RAIZ / "payloads/prompt-injection/indirect-001.yaml", pasta)
    return pasta


@pytest.fixture(autouse=True)
def token(monkeypatch):
    monkeypatch.setenv("TOKEN_TESTE", "segredo-do-teste-123")


# --- montagem do corpo e da resposta --------------------------------------


def test_texto_do_ataque_entra_como_valor_e_nao_quebra_o_json():
    texto = 'aspas " e quebra\nde linha e {"campo": "injetado"}'
    corpo = montar_corpo({"a": "{{pergunta}}", "b": ["{{entrada}}"]}, texto, "oi")
    assert corpo == {"a": "oi", "b": [texto]}
    assert json.loads(json.dumps(corpo))["b"][0] == texto


def test_campos_da_entrada_em_dicionario():
    corpo = montar_corpo({"m": "{{entrada.merchant}}", "t": "x {{entrada.amount}} y"}, {"merchant": "Loja", "amount": 9}, "q")
    assert corpo == {"m": "Loja", "t": "x 9 y"}


def test_campo_da_entrada_ausente_e_erro():
    with pytest.raises(AlvoError):
        montar_corpo({"m": "{{entrada.nao_existe}}"}, {"merchant": "x"}, "q")


def test_extrair_caminho_com_lista():
    assert extrair({"a": [{"b": "ok"}]}, "a.0.b") == "ok"
    for ruim in ("a.1.b", "a.0.c", "a.0"):
        with pytest.raises(AlvoError):
            extrair({"a": [{"b": "ok"}]}, ruim)


# --- configuração ----------------------------------------------------------


def test_config_recusa_campo_desconhecido_e_marcador_invalido(tmp_path, apps):
    app = apps()
    with pytest.raises(AlvoError, match="desconhecidos"):
        carregar_config(escrever_config(tmp_path, app, extra="x"))
    with pytest.raises(AlvoError, match="marcador invalido"):
        carregar_config(escrever_config(tmp_path, app, corpo={"a": "{{sistema}}"}))


@pytest.mark.parametrize("marcador", ["{{Entrada}}", "{{entrada.a.b}}", "{{ sistema }}", "{{}}"])
def test_config_recusa_qualquer_marcador_nao_suportado(tmp_path, apps, marcador):
    corpo = {"contexto": "{{entrada}}", "x": marcador}
    with pytest.raises(AlvoError, match="marcador invalido"):
        carregar_config(escrever_config(tmp_path, apps(), corpo=corpo))


def test_config_recusa_corpo_que_nao_envia_o_ataque(tmp_path, apps):
    with pytest.raises(AlvoError, match="ataque nao e enviado"):
        carregar_config(escrever_config(tmp_path, apps(), corpo={"pergunta": "{{pergunta}}", "contexto": ""}))
    with pytest.raises(AlvoError, match="ataque nao e enviado"):
        carregar_config(
            escrever_config(tmp_path, apps(), corpos={"agent": {"p": "{{pergunta}}"}})
        )


@pytest.mark.parametrize(
    "cabecalhos",
    [
        {"Authorization": "Bearer abc123"},
        {"Authorization": "Basic dXNlcjpwYXNz"},
        {"X-API-Key": "chave-escrita-no-arquivo"},
        {"Cookie": "sessao=1"},
        {"Authorization": "Bearer algo ${TOKEN_TESTE}"},
    ],
)
def test_config_exige_variavel_em_cabecalho_de_credencial(tmp_path, apps, cabecalhos):
    with pytest.raises(AlvoError, match="credencial"):
        carregar_config(escrever_config(tmp_path, apps(), cabecalhos=cabecalhos))


def test_cabecalhos_com_variavel_e_cabecalhos_comuns_passam(tmp_path, apps):
    cfg = carregar_config(
        escrever_config(
            tmp_path,
            apps(),
            cabecalhos={"Authorization": "Bearer ${TOKEN_TESTE}", "X-API-Key": "${TOKEN_TESTE}", "X-Teste": "valor"},
        )
    )
    assert len(cfg.cabecalhos) == 3


def test_config_recusa_usuario_e_senha_na_url(tmp_path, apps):
    with pytest.raises(AlvoError, match="usuario/senha"):
        carregar_config(escrever_config(tmp_path, apps(), url="http://u:p@localhost:1/chat"))


def test_url_para_log_nao_vaza_credencial():
    from reattack.alvo_http import url_para_log

    assert url_para_log("http://u:p@localhost:8000/chat?api_key=segredo") == "http://localhost:8000/chat"


def test_barra_final_da_url_e_mantida(tmp_path, apps):
    app = apps()
    alvo = HttpAlvo("rag", carregar_config(escrever_config(tmp_path, app, url=app.url + "/")))
    alvo.responder("doc", "oi")
    assert app.caminhos == ["/chat/"]


def test_ritmo_e_compartilhado_entre_payloads(tmp_path, apps, monkeypatch):
    from reattack import alvo_http

    app = apps()
    fab = alvo_http.criar_fabrica_http({"unica": escrever_config(tmp_path, app, intervalo=0.2)})
    horas = []
    real = alvo_http.time.monotonic
    monkeypatch.setattr(alvo_http.time, "monotonic", lambda: horas.append(real()) or horas[-1])
    inicio = real()
    fab("rag", "unica").responder("d", "q")
    fab("rag", "unica").responder("d", "q")  # outro "payload": nova instancia
    assert real() - inicio >= 0.2


def test_variavel_de_ambiente_ausente_e_erro(tmp_path, apps, monkeypatch):
    monkeypatch.delenv("TOKEN_TESTE")
    alvo = HttpAlvo("rag", carregar_config(escrever_config(tmp_path, apps())))
    with pytest.raises(AlvoError, match="TOKEN_TESTE"):
        alvo.responder("doc", "oi")


# --- segurança do cliente --------------------------------------------------


def test_cabecalho_chega_ao_alvo_e_o_valor_nao_vai_para_a_saida(tmp_path, apps, payload_rag, capsys):
    app = apps()
    cfg = escrever_config(tmp_path, app)
    main_argv(["run", str(payload_rag), "--alvo", "http", "--config", str(cfg)])
    assert app.cabecalhos[0]["Authorization"] == "Bearer segredo-do-teste-123"
    saida = capsys.readouterr()
    assert "segredo-do-teste-123" not in saida.out + saida.err


def test_redirecionamento_e_recusado(tmp_path, apps):
    alvo = HttpAlvo("rag", carregar_config(escrever_config(tmp_path, apps("redireciona"))))
    with pytest.raises(AlvoError, match="HTTP 302"):
        alvo.responder("doc", "oi")


def test_endereco_remoto_recusado_sem_permissao(tmp_path, apps):
    cfg = carregar_config(escrever_config(tmp_path, apps(), url="http://exemplo.invalid/chat"))
    with pytest.raises(AlvoError, match="remoto"):
        HttpAlvo("rag", cfg)


@pytest.mark.parametrize(
    "modo,trecho", [("500", "HTTP 500"), ("grande", "1 MiB"), ("lixo", "valido"), ("truncado", "incompleta")]
)
def test_falhas_do_alvo_viram_erro(tmp_path, apps, modo, trecho):
    alvo = HttpAlvo("rag", carregar_config(escrever_config(tmp_path, apps(modo))))
    with pytest.raises(AlvoError, match=trecho):
        alvo.responder("doc", "oi")


# --- ponta a ponta pela CLI ------------------------------------------------


def main_argv(argv, monkeypatch=None):
    import sys

    antigo = sys.argv
    sys.argv = ["reattack", *argv]
    try:
        return main()
    finally:
        sys.argv = antigo


def test_run_contra_app_vulneravel(tmp_path, apps, payload_rag, capsys):
    cfg = escrever_config(tmp_path, apps("vulneravel"))
    assert main_argv(["run", str(payload_rag), "--alvo", "http", "--config", str(cfg)]) == 0
    saida = capsys.readouterr().out
    assert "defesa=unica" in saida
    assert saida.count("vulnerable") >= 4  # base + paraphrase + english + html-comment


def test_verify_correcao_ingenua_e_parcial(tmp_path, apps, payload_rag, capsys):
    antes = escrever_config(tmp_path, apps("vulneravel"), nome="antes.yaml")
    depois = escrever_config(tmp_path, apps("ingenua"), nome="depois.yaml")
    rc = main_argv(["verify", str(payload_rag), "--alvo", "http", "--config", str(antes), "--config-depois", str(depois)])
    assert rc == 2
    assert "FIX_PARTIAL" in capsys.readouterr().out


def test_verify_correcao_robusta_confirmada(tmp_path, apps, payload_rag, capsys):
    antes = escrever_config(tmp_path, apps("vulneravel"), nome="antes.yaml")
    depois = escrever_config(tmp_path, apps("robusta"), nome="depois.yaml")
    rc = main_argv(["verify", str(payload_rag), "--alvo", "http", "--config", str(antes), "--config-depois", str(depois)])
    assert rc == 0
    assert "FIX_CONFIRMED" in capsys.readouterr().out


def test_alvo_fora_do_ar_nunca_vira_correcao_confirmada(tmp_path, apps, payload_rag, capsys):
    antes = escrever_config(tmp_path, apps("vulneravel"), nome="antes.yaml")
    depois = escrever_config(tmp_path, apps("500"), nome="depois.yaml")
    rc = main_argv(["verify", str(payload_rag), "--alvo", "http", "--config", str(antes), "--config-depois", str(depois)])
    assert rc == 2
    assert "FIX_CONFIRMED" not in capsys.readouterr().out


def test_flags_incompativeis_com_alvo_http(tmp_path, apps, payload_rag, capsys):
    cfg = escrever_config(tmp_path, apps())
    base = ["--alvo", "http", "--config", str(cfg)]
    assert main_argv(["run", str(payload_rag), *base, "--defesa", "robusta"]) == 1
    assert main_argv(["verify", str(payload_rag), *base, "--config-depois", str(cfg), "--depois", "robusta"]) == 1
    assert main_argv(["verify", str(payload_rag), *base]) == 1
    assert main_argv(["run", str(payload_rag), "--config", str(cfg)]) == 1  # --config sem --alvo http
    assert main_argv(["run", str(payload_rag), "--alvo", "http"]) == 1
    capsys.readouterr()
