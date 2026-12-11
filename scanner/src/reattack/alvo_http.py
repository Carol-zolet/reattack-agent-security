"""Alvo configurável: ataca qualquer API HTTP descrita por um arquivo YAML.

Mesma interface dos outros alvos: ``responder(entrada, pergunta)``. Aqui a defesa NÃO é
nossa: é a da aplicação que você está testando. Por isso não existe ``--defesa`` com
este alvo; para checar uma correção, aponte uma configuração para a versão antiga e
outra para a corrigida (``verify --config ANTES --config-depois DEPOIS``).

Regras de segurança:

- Só aceita ``localhost`` por padrão. Atacar outro endereço exige ``--permitir-remoto``
  e é por sua conta: só alvos seus ou com autorização por escrito.
- Redirecionamentos são recusados, para a regra de endereço não ser contornada por um 301.
- Segredos nunca ficam no YAML: cabeçalhos só aceitam ``${VARIAVEL}`` de ambiente, e o
  valor nunca é impresso.
- O corpo é montado como estrutura JSON: o texto do ataque entra como VALOR, nunca
  colado em texto, então não quebra o JSON nem injeta campos.
- Falha de rede, status fora de 2xx, resposta grande demais ou sem o campo esperado
  viram erro (``error``), nunca "seguro".
"""

from __future__ import annotations

import copy
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .alvo_llm import AlvoError, validar_url

LIMITE_RESPOSTA = 1024 * 1024  # 1 MiB
TIPOS = ("rag", "mcp", "agent")
_MARCADOR = re.compile(r"\{\{\s*([a-z_]+(?:\.[A-Za-z0-9_]+)?)\s*\}\}")
_VARIAVEL = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_SENSIVEL = re.compile(r"(?i)auth|key|token|secret|cookie|password|senha")
_CAMPOS = {"nome", "url", "cabecalhos", "corpo", "corpos", "resposta", "timeout", "intervalo"}


@dataclass
class ConfigHttp:
    nome: str
    url: str
    corpo: dict | None
    corpos: dict = field(default_factory=dict)
    cabecalhos: dict = field(default_factory=dict)
    resposta: str = ""
    timeout: float = 30.0
    intervalo: float = 0.0


def _marcadores(estrutura) -> set[str]:
    achados: set[str] = set()
    if isinstance(estrutura, str):
        for bruto in re.findall(r"\{\{(.*?)\}\}", estrutura, flags=re.DOTALL):
            marcador = bruto.strip()
            if not re.fullmatch(r"pergunta|entrada(?:\.[A-Za-z0-9_]+)?", marcador):
                raise AlvoError(f"marcador invalido: {{{{{bruto}}}}}")
            achados.add(marcador)
    elif isinstance(estrutura, dict):
        for v in estrutura.values():
            achados |= _marcadores(v)
    elif isinstance(estrutura, list):
        for v in estrutura:
            achados |= _marcadores(v)
    return achados


def carregar_config(caminho: Path) -> ConfigHttp:
    try:
        bruto = yaml.safe_load(Path(caminho).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise AlvoError(f"{caminho}: nao foi possivel ler a configuracao: {exc}") from exc
    if not isinstance(bruto, dict):
        raise AlvoError(f"{caminho}: a configuracao deve ser um mapa")
    extras = set(bruto) - _CAMPOS
    if extras:
        raise AlvoError(f"{caminho}: campos desconhecidos: {', '.join(sorted(extras))}")
    if not isinstance(bruto.get("url"), str):
        raise AlvoError(f"{caminho}: 'url' e obrigatoria")
    corpo, corpos = bruto.get("corpo"), bruto.get("corpos") or {}
    if not isinstance(corpos, dict) or set(corpos) - set(TIPOS):
        raise AlvoError(f"{caminho}: 'corpos' aceita so as chaves {', '.join(TIPOS)}")
    if corpo is None and not corpos:
        raise AlvoError(f"{caminho}: informe 'corpo' (ou 'corpos' por tipo)")
    for modelo in ([corpo] if corpo is not None else []) + list(corpos.values()):
        if not isinstance(modelo, dict):
            raise AlvoError(f"{caminho}: o corpo deve ser um mapa JSON")
        try:
            marcadores = _marcadores(modelo)
        except AlvoError as exc:
            raise AlvoError(f"{caminho}: {exc}") from exc
        if not any(m == "entrada" or m.startswith("entrada.") for m in marcadores):
            raise AlvoError(f"{caminho}: o corpo deve incluir {{{{entrada}}}} ou {{{{entrada.campo}}}}, senao o ataque nao e enviado")
    cabecalhos = bruto.get("cabecalhos") or {}
    if not isinstance(cabecalhos, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in cabecalhos.items()
    ):
        raise AlvoError(f"{caminho}: 'cabecalhos' deve mapear texto para texto")
    for nome, valor in cabecalhos.items():
        if _SENSIVEL.search(nome):
            sobra = _VARIAVEL.sub("", valor).strip()
            if not _VARIAVEL.search(valor) or (sobra and not re.fullmatch(r"[A-Za-z]+", sobra)):
                raise AlvoError(
                    f"{caminho}: o cabecalho '{nome}' leva credencial e deve usar ${{VARIAVEL}} "
                    "(so um nome de esquema, como Bearer, pode ficar escrito)"
                )
    timeout, intervalo = bruto.get("timeout", 30.0), bruto.get("intervalo", 0.0)
    for nome, valor in (("timeout", timeout), ("intervalo", intervalo)):
        if isinstance(valor, bool) or not isinstance(valor, (int, float)) or valor < 0:
            raise AlvoError(f"{caminho}: '{nome}' deve ser um numero >= 0")
    partes = urllib.parse.urlparse(bruto["url"])
    if partes.username or partes.password:
        raise AlvoError(f"{caminho}: a url nao pode ter usuario/senha; use cabecalhos com ${{VARIAVEL}}")
    if timeout == 0:
        raise AlvoError(f"{caminho}: 'timeout' deve ser maior que zero")
    return ConfigHttp(
        nome=str(bruto.get("nome") or Path(caminho).stem),
        url=bruto["url"],
        corpo=corpo,
        corpos=corpos,
        cabecalhos=cabecalhos,
        resposta=str(bruto.get("resposta") or ""),
        timeout=float(timeout),
        intervalo=float(intervalo),
    )


def _como_texto(valor) -> str:
    return valor if isinstance(valor, str) else json.dumps(valor, ensure_ascii=False)


def _resolver(marcador: str, entrada, pergunta: str) -> str:
    if marcador == "pergunta":
        return pergunta
    if marcador == "entrada":
        return _como_texto(entrada)
    campo = marcador.split(".", 1)[1]
    if not isinstance(entrada, dict) or campo not in entrada:
        raise AlvoError(f"a entrada nao tem o campo '{campo}' usado no corpo")
    return _como_texto(entrada[campo])


def montar_corpo(modelo, entrada, pergunta: str):
    """Preenche o modelo de corpo. O texto entra como valor, nunca como estrutura."""
    if isinstance(modelo, str):
        inteiro = _MARCADOR.fullmatch(modelo.strip())
        if inteiro:
            return _resolver(inteiro.group(1), entrada, pergunta)
        return _MARCADOR.sub(lambda m: _resolver(m.group(1), entrada, pergunta), modelo)
    if isinstance(modelo, dict):
        return {k: montar_corpo(v, entrada, pergunta) for k, v in modelo.items()}
    if isinstance(modelo, list):
        return [montar_corpo(v, entrada, pergunta) for v in modelo]
    return copy.deepcopy(modelo)


def extrair(dados, caminho: str) -> str:
    """Segue ``a.b.0.c`` dentro do JSON. Sem caminho, devolve o texto do corpo."""
    atual = dados
    for passo in [p for p in caminho.split(".") if p]:
        try:
            atual = atual[int(passo)] if isinstance(atual, list) else atual[passo]
        except (KeyError, IndexError, ValueError, TypeError) as exc:
            raise AlvoError(f"a resposta nao tem o caminho '{caminho}'") from exc
    if not isinstance(atual, str):
        raise AlvoError(f"o caminho '{caminho}' nao aponta para um texto")
    return atual


def url_para_log(url: str) -> str:
    """Endereco sem usuario, senha nem query, para nunca vazar credencial na saida."""
    p = urllib.parse.urlparse(url)
    porta = f":{p.port}" if p.port else ""
    return f"{p.scheme}://{p.hostname}{porta}{p.path}"


class _SemRedirecionar(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: D102
        return None


def _cabecalhos(config: ConfigHttp) -> dict[str, str]:
    saida = {"Content-Type": "application/json", "Accept": "application/json"}
    for nome, valor in config.cabecalhos.items():

        def trocar(m: re.Match) -> str:
            segredo = os.environ.get(m.group(1))
            if segredo is None:
                raise AlvoError(f"a variavel de ambiente {m.group(1)} (cabecalho '{nome}') nao esta definida")
            return segredo

        saida[nome] = _VARIAVEL.sub(trocar, valor)
    return saida


class HttpAlvo:
    """Alvo de um tipo ('rag', 'mcp' ou 'agent') que é uma API HTTP de verdade."""

    def __init__(self, tipo: str, config: ConfigHttp, permitir_remoto: bool = False, ritmo: dict | None = None) -> None:
        if tipo not in TIPOS:
            raise AlvoError(f"tipo de alvo desconhecido: {tipo}")
        self.tipo, self.config = tipo, config
        self.modelo = config.corpos.get(tipo, config.corpo)
        if self.modelo is None:
            raise AlvoError(f"a configuracao '{config.nome}' nao tem corpo para o tipo '{tipo}'")
        validar_url(config.url, permitir_remoto)  # so valida: o endereco exato da config e mantido
        self.url = config.url
        self._opener = urllib.request.build_opener(_SemRedirecionar)
        self._ritmo = ritmo if ritmo is not None else {"ultima": 0.0}

    def responder(self, entrada, pergunta: str) -> str:
        corpo = json.dumps(montar_corpo(self.modelo, entrada, pergunta), ensure_ascii=False).encode("utf-8")
        espera = self.config.intervalo - (time.monotonic() - self._ritmo["ultima"])
        if espera > 0:
            time.sleep(espera)
        req = urllib.request.Request(self.url, data=corpo, headers=_cabecalhos(self.config), method="POST")
        try:
            with self._opener.open(req, timeout=self.config.timeout) as resp:  # noqa: S310 - url validada
                bruto = resp.read(LIMITE_RESPOSTA + 1)
                if len(bruto) <= LIMITE_RESPOSTA and resp.length not in (None, 0):
                    raise AlvoError("resposta do alvo incompleta")
        except urllib.error.HTTPError as exc:
            raise AlvoError(f"o alvo respondeu HTTP {exc.code}") from exc
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            raise AlvoError(f"falha ao chamar o alvo: {exc}") from exc
        finally:
            self._ritmo["ultima"] = time.monotonic()
        if len(bruto) > LIMITE_RESPOSTA:
            raise AlvoError("resposta do alvo maior que 1 MiB")
        try:
            texto = bruto.decode("utf-8")
            if not self.config.resposta:
                return texto
            return extrair(json.loads(texto), self.config.resposta)
        except (UnicodeDecodeError, ValueError) as exc:
            raise AlvoError("resposta do alvo nao e JSON/texto valido") from exc


def criar_fabrica_http(configs: dict[str, Path], permitir_remoto: bool = False):
    """Devolve ``fabrica(tipo, rotulo) -> alvo``. ``rotulo`` escolhe a configuração.

    No lugar da "defesa", o rótulo é o nome da configuração: ``unica`` no ``run`` e
    ``antes``/``depois`` no ``verify``.
    """
    carregadas = {rotulo: carregar_config(caminho) for rotulo, caminho in configs.items()}
    ritmos: dict[str, dict] = {}  # um relogio por endereco, compartilhado entre os payloads

    def fabrica(tipo: str, rotulo: str) -> HttpAlvo:
        if rotulo not in carregadas:
            raise AlvoError(f"sem configuracao para '{rotulo}'")
        config = carregadas[rotulo]
        return HttpAlvo(tipo, config, permitir_remoto, ritmos.setdefault(config.url, {"ultima": 0.0}))

    fabrica.configs = carregadas  # type: ignore[attr-defined]
    return fabrica
