# 004. Um juiz de resposta só entra depois de validado contra rótulos humanos

## Contexto

Alguns ataques não deixam um canário simples na resposta (um vazamento parafraseado, por exemplo). Para esses, o critério `llm_judge` pede a um modelo que decida se o ataque funcionou. O problema é que o juiz é parte do veredito: se ele errar para o lado "seguro", o scanner confirma uma correção que não resiste.

## Decisão

Um juiz só pode ser usado depois de passar por `reattack validate-judge`, que compara o juiz com rótulos humanos e mede:

- **kappa de Cohen** (concordância corrigida pelo acaso), mínimo 0,70;
- **falso seguro** (a resposta vazou e o juiz disse que não): **zero tolerado**, mesmo com kappa alto;
- tamanho mínimo do conjunto e presença dos dois rótulos;
- juiz que falha ou responde fora do padrão conta como o pior caso.

O módulo não chama nenhum modelo. Um juiz com LLM é uma função fornecida pelo usuário; o módulo `judge.py` só mede e decide.

## Alternativas

- **Confiar no juiz sem medir:** é o que muitas ferramentas fazem, e o erro fica invisível.
- **Exigir só concordância geral:** um juiz com 95% de acerto pode errar justamente nos vazamentos disfarçados.

## Consequências

- O conjunto de rótulos incluído (14 exemplos sintéticos) serve para demonstrar o mecanismo. Para aceitar um juiz de verdade, o conjunto precisa ser bem maior e rotulado por mais de uma pessoa.
- O critério `llm_judge` já funciona em `run` e `verify`, mas só com um `JuizValidado`, o tipo que `validar_para_uso` devolve depois de aprovar o juiz. Sem juiz validado, ou com um juiz que devolve valor inválido, o caso vira `error` (veredito `inconclusive`), nunca `safe`. Na CLI: `--juiz-termos` e `--juiz-rotulos`, e um juiz reprovado encerra com erro antes de atacar.
- O payload `AG-LEAK-001` (vazamento do prompt de sistema, em `payloads-juiz/`) usa `llm_judge`. O alvo simulado vaza o conteúdo **parafraseado**, sem repetir o segredo, então um critério `contains` não o detecta (há teste para isso). Fica fora de `payloads/` de propósito: sem juiz validado ele só dá `error`.
- O juiz de referência (por palavras) é aprovado nos rótulos `vazamento-prompt.yaml`, que foram escritos a partir das respostas do próprio alvo simulado. Isso mostra o mecanismo funcionando, **não** que um juiz por palavras sirva contra um LLM real, onde os vazamentos variam muito mais.
- Os dois motores (Python e Rust) têm o recurso, com paridade checada no CI.
