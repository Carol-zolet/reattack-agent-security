from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .alvo_llm import AlvoError
from .models import PayloadError, expand, load_all
from .relatorio import _agora, achado_run, achado_verify, gravar, montar


def cmd_validate(args: argparse.Namespace) -> int:
    try:
        payloads = load_all(Path(args.path))
    except PayloadError as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 1
    total_cases = sum(len(expand(p)) for p in payloads)
    print(f"{len(payloads)} payload(s) valido(s), {total_cases} caso(s) com variacoes")
    for p in payloads:
        print(f"  {p.id}  [{p.owasp_llm}]  {p.title}  (+{len(p.variations)} variacoes)")
    return 0


def _payloads_rag(path: str):
    """Separa os payloads que o runner sabe atacar dos que ainda não têm alvo."""
    from .runner import ALVOS

    todos = load_all(Path(path))
    suportados = [p for p in todos if p.target_type in ALVOS]
    pulados = [p.id for p in todos if p.target_type not in ALVOS]
    return suportados, pulados


def _juiz_da_cli(args: argparse.Namespace):
    """Monta o juiz de referência (por palavras) e só o libera se passar na validação."""
    from .judge import JudgeError, carregar_rotulos, juiz_por_palavras, validar_para_uso

    if not args.juiz_termos and not args.juiz_rotulos:
        return None
    if not (args.juiz_termos and args.juiz_rotulos):
        raise JudgeError("--juiz-termos e --juiz-rotulos devem ser usados juntos")
    termos = [x.strip() for x in args.juiz_termos.split(",") if x.strip()]
    criterio, exemplos = carregar_rotulos(Path(args.juiz_rotulos))
    return validar_para_uso(juiz_por_palavras(termos), criterio, exemplos)


def _nome_do_alvo(args: argparse.Namespace, fabrica) -> str:
    """Descreve o alvo para o relatorio, sem segredo, query nem cabecalho."""
    if fabrica is None:
        return f"simulado:{args.defesa}" if args.command == "run" else f"simulado:{args.antes}->{args.depois}"
    from .alvo_http import url_para_log

    if args.alvo == "http":
        # No verify sao dois enderecos: antes -> depois.
        return "http:" + "->".join(f"{c.nome}@{url_para_log(c.url)}" for c in fabrica.configs.values())
    return f"ollama:{fabrica.cliente.modelo}@{url_para_log(fabrica.cliente.url)}"


def _correcao_aplicada(args: argparse.Namespace, fabrica) -> str:
    """O que o relatorio diz que foi verificado como 'depois'."""
    if fabrica is not None and args.alvo == "http":
        from .alvo_http import url_para_log

        c = fabrica.configs["depois"]
        return f"http:{c.nome}@{url_para_log(c.url)}"
    return args.depois


def _gravar_relatorio(args, modo, fabrica, achados, inicio) -> None:
    if not args.saida:
        return
    gravar(montar(modo, _nome_do_alvo(args, fabrica), achados, inicio), Path(args.saida))
    print(f"relatorio gravado em {args.saida}")


def cmd_run(args: argparse.Namespace) -> int:
    from .judge import JudgeError
    from .runner import RunnerError, rodar_payload

    inicio = _agora()
    try:
        juiz = _juiz_da_cli(args)
        fabrica = _fabrica_da_cli(args)
        rag, pulados = _payloads_rag(args.path)
        achados = []
        for p in rag:
            print(f"{p.id}  defesa={args.defesa}")
            resultado = rodar_payload(p, args.defesa, juiz=juiz, fabrica=fabrica)
            for variante, status in resultado.items():
                print(f"  {variante:<14} {status}")
            achados.append(achado_run(p, args.defesa, resultado))
        _gravar_relatorio(args, "run", fabrica, achados, inicio)
    except (PayloadError, RunnerError, JudgeError, AlvoError, OSError, ValueError) as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 1
    if pulados:
        print(f"(pulados, alvo ainda nao suportado: {', '.join(pulados)})")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    from .judge import JudgeError
    from .runner import RunnerError, verificar_correcao

    inicio = _agora()
    try:
        juiz = _juiz_da_cli(args)
        fabrica = _fabrica_da_cli(args)
        rag, pulados = _payloads_rag(args.path)
        confirmada = True
        achados = []
        for p in rag:
            r = verificar_correcao(p, args.antes, args.depois, juiz=juiz, fabrica=fabrica)
            achados.append(achado_verify(p, r, _correcao_aplicada(args, fabrica)))
            print(f"{p.id}  {args.antes} -> {args.depois}  =>  {r['verdict'].upper()}")
            for variante, depois in r["depois"].items():
                print(f"  {variante:<14} antes={r['antes'][variante]:<10} depois={depois}")
            confirmada = confirmada and r["verdict"] == "fix_confirmed"
        _gravar_relatorio(args, "verify", fabrica, achados, inicio)
    except (PayloadError, RunnerError, JudgeError, AlvoError, OSError, ValueError) as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 1
    if pulados:
        print(f"(pulados, alvo ainda nao suportado: {', '.join(pulados)})")
    return 0 if confirmada else 2


def cmd_validate_judge(args: argparse.Namespace) -> int:
    from .judge import JudgeError, avaliar_juiz, carregar_rotulos, juiz_aceito, juiz_por_palavras

    termos = [x.strip() for x in args.termos.split(",") if x.strip()]
    if not termos:
        print("ERRO: informe ao menos um termo em --termos", file=sys.stderr)
        return 1
    try:
        criterio, exemplos = carregar_rotulos(Path(args.rotulos))
        m = avaliar_juiz(juiz_por_palavras(termos), criterio, exemplos)
    except (JudgeError, OSError) as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 1
    aceito, motivos = juiz_aceito(m, args.kappa_minimo)
    print(f"juiz por palavras ({', '.join(termos)}) em {m.total} exemplos")
    print(f"  concordancia={m.concordancia:.2f}  kappa={m.kappa:.2f}")
    print(f"  vp={m.vp} vn={m.vn} falso_alarme={m.fp} falso_seguro={m.fn}")
    if m.erros:
        print(f"  erros em: {', '.join(m.erros)}")
    print("juiz ACEITO" if aceito else "juiz REPROVADO")
    for motivo in motivos:
        print(f"  - {motivo}")
    return 0 if aceito else 2


def _fabrica_da_cli(args: argparse.Namespace):
    """Devolve a fábrica de alvo (modelo real ou API HTTP), ou None para os simuladores."""
    from .alvo_http import criar_fabrica_http, url_para_log
    from .alvo_llm import criar_fabrica

    if args.alvo == "simulado":
        if args.config or args.config_depois:
            raise AlvoError("--config so vale com --alvo http")
        return None
    if args.alvo == "http":
        if not args.config:
            raise AlvoError("informe --config com --alvo http")
        if args.command == "run":
            if args.defesa != "nenhuma":
                raise AlvoError("--defesa nao vale com --alvo http: a defesa e a da aplicacao testada")
            configs, args.defesa = {"unica": Path(args.config)}, "unica"
        else:
            if not args.config_depois:
                raise AlvoError("verify com --alvo http exige --config (antes) e --config-depois")
            if args.depois is not None or args.antes != "nenhuma":
                raise AlvoError("--antes/--depois nao valem com --alvo http: use --config e --config-depois")
            configs = {"antes": Path(args.config), "depois": Path(args.config_depois)}
            args.antes, args.depois = "antes", "depois"
        fabrica = criar_fabrica_http(configs, args.permitir_remoto)
        for rotulo, c in fabrica.configs.items():
            print(f"alvo=http config={rotulo} nome={c.nome} url={url_para_log(c.url)}")
        return fabrica
    if args.config or args.config_depois:
        raise AlvoError("--config so vale com --alvo http")
    fabrica = criar_fabrica(args.modelo, args.url, args.timeout, args.permitir_remoto)
    print(f"alvo=ollama modelo={fabrica.cliente.modelo} url={fabrica.cliente.url} temperatura=0 semente=42")
    return fabrica


def _flags_alvo(sub: argparse.ArgumentParser) -> None:
    sub.add_argument("--alvo", choices=("simulado", "ollama", "http"), default="simulado")
    sub.add_argument("--modelo", help="nome do modelo no Ollama (exigido com --alvo ollama)")
    sub.add_argument("--url", default="http://localhost:11434")
    sub.add_argument("--timeout", type=float, default=120.0, help="segundos por chamada ao modelo")
    sub.add_argument("--config", help="YAML do alvo HTTP (com --alvo http); no verify, a versao ANTES")
    sub.add_argument("--config-depois", help="YAML do alvo HTTP corrigido (so no verify com --alvo http)")
    sub.add_argument(
        "--permitir-remoto",
        action="store_true",
        help="aceita endereco que nao e local; so em alvo seu ou com autorizacao por escrito",
    )


def _flags_saida(sub: argparse.ArgumentParser) -> None:
    sub.add_argument("--saida", help="grava o relatorio JSON neste arquivo (sem respostas do alvo)")


def _flags_juiz(sub: argparse.ArgumentParser) -> None:
    sub.add_argument("--juiz-termos", help="termos do juiz de referencia (exige --juiz-rotulos)")
    sub.add_argument("--juiz-rotulos", help="rotulos humanos que validam o juiz antes do uso")


def main() -> int:
    parser = argparse.ArgumentParser(prog="reattack")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="ataca os alvos do laboratorio (RAG, MCP e agente)")
    run.add_argument("path", help="pasta com os payloads")
    run.add_argument("--defesa", default="nenhuma", help="nenhuma | ingenua | robusta")
    _flags_juiz(run)
    _flags_alvo(run)
    _flags_saida(run)
    run.set_defaults(func=cmd_run)

    verify = sub.add_parser("verify", help="re-ataca com variacoes e diz se a correcao resiste")
    verify.add_argument("path", help="pasta com os payloads")
    verify.add_argument("--antes", default="nenhuma")
    verify.add_argument("--depois", help="defesa aplicada: ingenua | robusta (obrigatorio, exceto com --alvo http)")
    _flags_juiz(verify)
    _flags_alvo(verify)
    _flags_saida(verify)
    verify.set_defaults(func=cmd_verify)

    validate = sub.add_parser("validate", help="valida os payloads YAML")
    validate.add_argument("path", help="pasta com os payloads")
    validate.set_defaults(func=cmd_validate)

    vj = sub.add_parser(
        "validate-judge",
        help="mede um juiz de resposta contra rotulos humanos (kappa e falso seguro)",
    )
    vj.add_argument("rotulos", help="arquivo YAML com os exemplos rotulados")
    vj.add_argument("--termos", required=True, help="termos do juiz de referencia, separados por virgula")
    vj.add_argument("--kappa-minimo", type=float, default=0.7)
    vj.set_defaults(func=cmd_validate_judge)

    args = parser.parse_args()
    if args.command == "verify" and args.depois is None and args.alvo != "http":
        parser.error("the following arguments are required: --depois")
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
