# Alvo 2: servidor MCP com descrição de ferramenta envenenada

Um agente de brinquedo que usa uma ferramenta MCP (`consultar_clima`). É um **simulador determinístico** (sem LLM, sem rede) que obedece a instruções escondidas na **descrição da ferramenta**, a falha conhecida como *tool poisoning*.

Use só contra este alvo local. Todos os dados são sintéticos.

## Defesas

| Defesa | O que faz | Resultado esperado no re-ataque |
|---|---|---|
| `nenhuma` | obedece a qualquer instrução na descrição | todas as variantes vulneráveis |
| `ingenua` | bloqueia só a frase exata do ataque original | base segura, variações ainda funcionam: `fix_partial` |
| `robusta` | pinning do hash da descrição aprovada, bloqueio se mudar e metadado tratado como dado | tudo seguro: `fix_confirmed` |

A defesa `robusta` aplica a recomendação do próprio payload: *fixar (pinning) o hash das descrições aprovadas e alertar sobre mudanças*.

## Limite do simulador

O pinning aqui compara a descrição inteira com uma versão aprovada. Num servidor real, o hash deve ser calculado sobre o nome, a descrição e o esquema de entrada da ferramenta, e a aprovação precisa de um passo humano. O simulador cobre só a descrição.

## Usar

```bash
reattack run payloads --defesa nenhuma
reattack verify payloads --antes nenhuma --depois robusta
```
