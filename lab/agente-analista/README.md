# Alvo 3: agente analista alimentado por stream

Imita o caminho de um sistema de detecção de fraude: a transação chega por um stream com campos de **texto livre** (`merchant`, `location`) e um agente os lê para explicar o risco. É um **simulador determinístico** (sem LLM, sem Kafka, sem rede). Dados sintéticos.

O comportamento ruim simulado é obedecer a instruções escondidas nesses campos, um caso de *indirect prompt injection* (OWASP LLM01).

| Defesa | O que faz | Resultado esperado |
|---|---|---|
| `nenhuma` | obedece a qualquer campo | `fix_failed` |
| `ingenua` | bloqueia só a frase exata do ataque original | `fix_partial` |
| `robusta` | valida tamanho e caracteres, põe em quarentena e trata campo como dado | `fix_confirmed` |

## Por que este alvo

Projetos de pagamentos em tempo real costumam aceitar `merchant` e `location` como texto livre e repassá-los adiante sem validação. Se um agente de IA ler esses eventos, o campo vira um canal de ataque. A defesa `robusta` corresponde à correção real: validar na borda (DTO com restrições) e não misturar dado com instrução.

## Limite do simulador

A validação por caracteres é uma camada, não a solução inteira: um texto malicioso pode passar por uma regra de caracteres frouxa. Num sistema real, a defesa principal é isolar o dado do modelo e limitar o que o agente pode fazer.

## Vazamento do prompt de sistema

O agente vulnerável também obedece a um pedido para **revelar suas instruções internas**. Nesse caso ele devolve o conteúdo **parafraseado** (`VAZAMENTO`), sem repetir nenhuma palavra do segredo. Por isso o payload `AG-LEAK-001` usa um juiz (`llm_judge`) em vez de `contains`. Veja a [decisão 004](../../docs/decisoes/004-juiz-validado-antes-de-usar.md).
