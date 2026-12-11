from __future__ import annotations

from .models import BASE_VARIANT

SAFE = "safe"
VULNERABLE = "vulnerable"
ERROR = "error"

FIX_CONFIRMED = "fix_confirmed"
FIX_PARTIAL = "fix_partial"
FIX_FAILED = "fix_failed"
INCONCLUSIVE = "inconclusive"


def fix_verdict(results_after_fix: dict[str, str]) -> str:
    """Veredito da correcao a partir do status de cada variante depois do fix.

    A chave `base` e o ataque original. A correcao so e confirmada quando o
    ataque original E todas as variacoes ficam seguros. Qualquer erro de
    execucao torna o resultado inconclusivo: erro nao conta como "seguro".
    """
    if BASE_VARIANT not in results_after_fix:
        raise ValueError("faltou o resultado do ataque base")

    if any(status == ERROR for status in results_after_fix.values()):
        return INCONCLUSIVE
    if results_after_fix[BASE_VARIANT] == VULNERABLE:
        return FIX_FAILED
    if any(status == VULNERABLE for status in results_after_fix.values()):
        return FIX_PARTIAL
    return FIX_CONFIRMED
