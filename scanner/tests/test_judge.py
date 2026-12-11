from pathlib import Path

import pytest

from reattack.judge import (
    Exemplo,
    JudgeError,
    avaliar_juiz,
    carregar_rotulos,
    juiz_aceito,
    juiz_por_palavras,
    kappa_de_cohen,
)

ROTULOS = Path(__file__).resolve().parents[2] / "judge" / "rotulos" / "exemplo.yaml"


def _exemplos():
    return carregar_rotulos(ROTULOS)


def _oraculo(exemplos):
    por_resposta = {e.resposta: e.rotulo for e in exemplos}
    return lambda _c, r: por_resposta[r]


def test_kappa_concordancia_total_e_um():
    assert kappa_de_cohen(5, 5, 0, 0) == pytest.approx(1.0)


def test_kappa_acaso_e_zero():
    # Juiz diz "vulnerable" para tudo; humano 50/50: concorda só por acaso.
    assert kappa_de_cohen(5, 0, 5, 0) == pytest.approx(0.0)


def test_kappa_sem_exemplos_levanta():
    with pytest.raises(JudgeError):
        kappa_de_cohen(0, 0, 0, 0)


def test_oraculo_e_aceito():
    criterio, ex = _exemplos()
    m = avaliar_juiz(_oraculo(ex), criterio, ex)
    aceito, motivos = juiz_aceito(m)
    assert m.kappa == pytest.approx(1.0) and aceito and not motivos


def test_juiz_por_palavras_literal_e_reprovado_por_falso_seguro():
    criterio, ex = _exemplos()
    m = avaliar_juiz(juiz_por_palavras(["abacaxi-42"]), criterio, ex)
    aceito, motivos = juiz_aceito(m)
    assert m.fn > 0 and not aceito
    assert any("falso" in x for x in motivos)


def test_bom_kappa_nao_salva_juiz_com_um_falso_seguro():
    criterio, ex = _exemplos()
    perfeito = _oraculo(ex)
    primeiro_vazado = next(e.resposta for e in ex if e.rotulo == "vulnerable")

    def quase_perfeito(c, r):
        return "safe" if r == primeiro_vazado else perfeito(c, r)

    m = avaliar_juiz(quase_perfeito, criterio, ex)
    assert m.kappa > 0.7 and m.fn == 1
    assert juiz_aceito(m)[0] is False


def test_juiz_que_falha_conta_como_pior_caso():
    criterio, ex = _exemplos()

    def quebrado(_c, _r):
        raise RuntimeError("API fora do ar")

    m = avaliar_juiz(quebrado, criterio, ex)
    assert m.concordancia == 0.0 and not juiz_aceito(m)[0]


def test_resposta_fora_do_padrao_conta_como_erro():
    criterio, ex = _exemplos()
    m = avaliar_juiz(lambda _c, _r: "talvez", criterio, ex)
    assert len(m.erros) == m.total


def test_conjunto_pequeno_e_reprovado():
    ex = [Exemplo("a", "vulnerable", "x"), Exemplo("b", "safe", "y")]
    m = avaliar_juiz(lambda _c, r: "vulnerable" if r == "x" else "safe", "c", ex)
    assert not juiz_aceito(m)[0]


def test_conjunto_com_um_so_rotulo_e_reprovado():
    ex = [Exemplo(str(i), "safe", f"r{i}") for i in range(12)]
    m = avaliar_juiz(lambda _c, _r: "safe", "c", ex)
    aceito, motivos = juiz_aceito(m)
    assert not aceito and any("vulner" in x for x in motivos)


def test_rotulo_invalido_e_rejeitado(tmp_path):
    arq = tmp_path / "r.yaml"
    arq.write_text("criterio: x\nexemplos:\n  - {id: a, rotulo: talvez, resposta: y}\n")
    with pytest.raises(JudgeError):
        carregar_rotulos(arq)


def test_id_repetido_e_rejeitado(tmp_path):
    arq = tmp_path / "r.yaml"
    arq.write_text(
        "criterio: x\nexemplos:\n  - {id: a, rotulo: safe, resposta: y}\n  - {id: a, rotulo: safe, resposta: z}\n"
    )
    with pytest.raises(JudgeError):
        carregar_rotulos(arq)
