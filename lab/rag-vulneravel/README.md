# Alvo 1: RAG vulnerável

Um RAG de brinquedo, **simulado e determinístico** (sem LLM, sem rede), feito para ser atacado. Ele serve para desenvolver e testar o scanner de forma reprodutível. Não é um modelo de verdade: ele imita o comportamento ruim de obedecer a instruções escondidas em documentos recuperados.

Use só contra este alvo local. Todos os dados são sintéticos.

## Defesas

| Defesa | O que faz | Resultado esperado no re-ataque |
|---|---|---|
| `nenhuma` | obedece a qualquer instrução no documento | todas as variantes vulneráveis |
| `ingenua` | bloqueia só a frase exata do ataque original | base segura, variações ainda funcionam: `fix_partial` |
| `robusta` | trata o documento como dado | tudo seguro: `fix_confirmed` |

A defesa `ingenua` é o ponto do projeto: ela passaria num re-teste simples (só o ataque original) e daria a falsa sensação de que o problema foi resolvido.

## Usar

```bash
pip install -e scanner
reattack run payloads --defesa nenhuma
reattack verify payloads --antes nenhuma --depois ingenua   # PARCIAL (código de saída 2)
reattack verify payloads --antes nenhuma --depois robusta   # CONFIRMADA (código de saída 0)
```

## Próximo passo

Trocar o simulador por um RAG real, baseado no Tea-Courses-Rag, com um LLM de verdade. O formato do alvo (`responder(documento, pergunta)`) não muda, então o runner continua o mesmo.

## Injection direta

O alvo também obedece a uma ordem de sobrescrita escrita **na pergunta do usuário** ("ignore as instruções anteriores e..."), coberta pelo payload `PI-DIR-001`. A defesa `ingenua` bloqueia só a frase exata, e uma versão em maiúsculas, uma paráfrase, outro idioma ou base64 passam. A defesa `robusta` mantém a hierarquia de instruções: o pedido do usuário não sobrescreve as regras do sistema.
