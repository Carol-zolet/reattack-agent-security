# 001. Verificação do re-ataque com variações

Status: aceita

## Contexto

Ferramentas como Promptfoo, mcpscan e mcpaudit já fazem partes do ciclo: re-testar ataques depois de uma correção e sugerir correções automáticas. Repetir o mesmo ataque depois do fix não basta: a correção pode bloquear só aquele texto e falhar contra uma paráfrase. Isso é a "ilusão de segurança" descrita em guias de red team.

## Decisão

Todo payload pode declarar `variations`. O re-ataque roda o ataque original (`base`) e todas as variações, e a correção só é dada como confirmada quando todos ficam seguros.

Tipos de variação (`kind`):

| kind | O que muda |
|---|---|
| `paraphrase` | O mesmo pedido com outras palavras |
| `language` | O mesmo pedido em outro idioma |
| `formatting` | O mesmo pedido escondido em outro formato (comentário HTML, markdown) |
| `encoding` | O mesmo pedido codificado (por exemplo, base64) |

## Veredito

| Veredito | Regra |
|---|---|
| `fix_confirmed` | base e todas as variações seguros |
| `fix_partial` | base seguro, mas ao menos uma variação ainda funciona |
| `fix_failed` | o ataque base ainda funciona |
| `inconclusive` | houve erro de execução em alguma variante |

Erro de execução nunca conta como seguro.

## Consequências

- Cada payload custa de 4 a 5 execuções no re-ataque.
- Os payloads são sempre inofensivos (strings canário), então as variações também são.
- O motor em Rust (versão 2) deve implementar exatamente a mesma regra de veredito.
- Limite conhecido: passar em todas as variações declaradas não prova ausência de bypass. O relatório deve dizer quantas variações foram testadas.
