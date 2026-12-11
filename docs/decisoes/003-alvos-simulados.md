# 003. Alvos simulados e determinísticos no laboratório

## Contexto

Para desenvolver um scanner é preciso algo para atacar. Um LLM de verdade deixa os testes lentos, caros e não determinísticos: o mesmo teste pode passar hoje e falhar amanhã sem que o código mude.

## Decisão

Os alvos (RAG, MCP e agente analista) são simuladores determinísticos, sem LLM e sem rede, com três defesas: `nenhuma`, `ingenua` e `robusta`. A defesa `ingenua` bloqueia só o texto exato do ataque original, para provar que o scanner distingue "passou no ataque base" de "a correção resiste".

## Consequências

- Os testes são rápidos, reproduzíveis e rodam no CI sem custo.
- O simulador prova a lógica do scanner, **não** a segurança de um sistema real. Isso está dito nos READMEs dos alvos.
- O próximo passo é um alvo com LLM real, mantendo a mesma interface (`responder(...)`).
