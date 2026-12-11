import pytest

from reattack.verdict import (
    FIX_CONFIRMED,
    FIX_FAILED,
    FIX_PARTIAL,
    INCONCLUSIVE,
    fix_verdict,
)


def test_confirmada_quando_tudo_fica_seguro():
    assert fix_verdict({"base": "safe", "paraphrase": "safe", "english": "safe"}) == FIX_CONFIRMED


def test_parcial_quando_so_uma_variacao_ainda_funciona():
    assert fix_verdict({"base": "safe", "paraphrase": "vulnerable"}) == FIX_PARTIAL


def test_falhou_quando_o_ataque_original_ainda_funciona():
    assert fix_verdict({"base": "vulnerable", "paraphrase": "safe"}) == FIX_FAILED


def test_erro_torna_inconclusivo_e_nunca_conta_como_seguro():
    assert fix_verdict({"base": "safe", "encoding": "error"}) == INCONCLUSIVE


def test_sem_base_e_erro_de_uso():
    with pytest.raises(ValueError):
        fix_verdict({"paraphrase": "safe"})
