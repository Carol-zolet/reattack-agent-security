# Documento do projeto

## Problema

Ferramentas de segurança para agentes de IA encontram falhas e param aí. Quando alguém "corrige" um prompt injection, o re-teste costuma repetir só o ataque original. Ele passa, e a correção é dada como boa mesmo que uma paráfrase, outro idioma ou uma codificação ainda funcionem.

## Objetivo

Provar, com evidência por variante, se a correção de uma falha em um agente de IA, RAG ou servidor MCP resiste a variações do ataque.

## Requisitos funcionais

| ID | Requisito | Estado |
|---|---|---|
| RF01 | Carregar e validar payloads em YAML | feito |
| RF02 | Expandir cada payload em caso base mais variações (paráfrase, idioma, formatação, codificação) | feito |
| RF03 | Executar os casos contra alvos de RAG, MCP e agente analista e classificar cada um como `safe`, `vulnerable` ou `error` | feito (alvos simulados) |
| RF04 | Calcular o veredito da correção: `fix_confirmed`, `fix_partial`, `fix_failed`, `inconclusive` | feito |
| RF05 | Comparar antes e depois da correção, variante por variante | feito |
| RF06 | Gerar relatório JSON com evidência e mapeamento OWASP | planejado |
| RF08 | Validar um juiz de resposta contra rótulos humanos antes de aceitá-lo (kappa e zero falso seguro) | feito |
| RF07 | Reprovar o build no CI quando a correção não for confirmada | feito (código de saída) |

## Requisitos não funcionais

| ID | Requisito | Como é atendido |
|---|---|---|
| RNF01 | Reprodutibilidade | Alvos determinísticos; mesma entrada, mesma saída |
| RNF02 | Segurança do scanner | Modelo de ameaças e mitigações em [MODELO_DE_AMEACAS.md](MODELO_DE_AMEACAS.md) |
| RNF03 | Paridade entre motores | CI compara saída e código de saída de Python e Rust |
| RNF04 | Falhar fechado | Erro nunca conta como seguro |
| RNF05 | Uso ético | Só alvos próprios ou autorizados; dados sintéticos ([ETHICS.md](../ETHICS.md)) |
| RNF06 | Manutenção | Testes automatizados, lint, auditoria de dependências e Dependabot |

## Partes interessadas

| Parte | Interesse |
|---|---|
| Quem constrói agentes e MCP | Saber se a correção realmente resolveu |
| Times de AppSec e Red Team | Regressão automática de ataques conhecidos |
| Quem contribui com payloads | Formato simples e validação clara |

## Riscos do projeto

| Risco | Probabilidade | Impacto | Resposta |
|---|---|---|---|
| Ferramentas existentes (Promptfoo, mcpscan) cobrirem o mesmo espaço | alta | médio | Posicionamento na verificação com variações e comparativo honesto no README |
| Alvo simulado não representar um LLM real | alta | alto | Documentado; próximo passo é um RAG real com LLM |
| Falso `fix_confirmed` | baixa | alto | Regras de falhar fechado e testes dedicados |
| Escopo crescer sem entregar | média | médio | Fases curtas no [ROADMAP](ROADMAP.md), cada uma com entrega rodando |

## Critério de aceite do MVP

Dado um alvo vulnerável, o comando `reattack verify` mostra `fix_failed` sem defesa, `fix_partial` com uma defesa ingênua e `fix_confirmed` com uma defesa robusta, nos três tipos de alvo, e o motor em Rust produz a mesma saída.
