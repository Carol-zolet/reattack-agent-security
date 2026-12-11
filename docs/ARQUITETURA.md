# Arquitetura

Visão geral de como o scanner funciona hoje. Tudo que está aqui existe no código; o que ainda falta fica marcado como planejado.

```mermaid
flowchart LR
    P[payloads/*.yaml<br/>ataques + variações] --> V[validação<br/>models / model.rs]
    V --> E[expand<br/>base + variações = casos]
    E --> R[runner<br/>dispara os casos]
    R -->|setup + inputs| T{alvo do laboratório}
    T --> T1[RAG simulado]
    T --> T2[MCP simulado]
    T --> T3[Agente analista simulado]
    T1 -->|resposta| D[detector<br/>contains / regex]
    T2 -->|resposta| D
    T3 -->|resposta| D
    D -->|safe / vulnerable / error| W[verdict<br/>fix_verdict]
    W --> O[saída do verify<br/>antes x depois por variante]
    D -.planejado.-> J[llm_judge]
    W -.planejado.-> J2[relatório JSON<br/>reports/schema]
```

## Componentes

| Componente | Python | Rust | Responsabilidade |
|---|---|---|---|
| Modelo e validação | `scanner/src/reattack/models.py` | `engine-rust/src/model.rs` | Carregar o YAML, validar, expandir variações |
| Runner | `runner.py` | `runner.rs` | Executar cada caso contra o alvo e decidir o status |
| Veredito | `verdict.py` | `verdict.rs` | Regra única da correção (decisão 001) |
| Alvos | `lab/rag-vulneravel`, `lab/mcp-vulneravel`, `lab/agente-analista` | `alvo.rs` (os três) | Simuladores vulneráveis de propósito, com 3 defesas |
| CLI | `cli.py` | `main.rs` | `validate`, `run`, `verify` |

## Contrato entre os dois motores

Os dois motores precisam produzir o mesmo resultado. O CI roda `validate`, `run` e `verify` nos dois e compara a saída e o código de saída. Se divergir, o build falha. Isso evita que o Rust vire um segundo produto que anda sozinho.

Código de saída de `verify`: `0` correção confirmada, `2` não confirmada (parcial, falhou ou inconclusiva), `1` erro de uso.

## Regras que não podem quebrar

- **Erro nunca conta como seguro.** Falha de execução vira `error` e o veredito fica `inconclusive`.
- **A correção só é confirmada se o ataque base e todas as variações ficarem seguros.**
- **O critério de sucesso é sempre o do payload base.** A variação muda o jeito de atacar, não o que significa vencer.
- **Alvos só locais e simulados** neste estágio. Nada ataca rede.

## Planejado

- Critério `llm_judge`, validado contra rótulos humanos (concordância entre avaliadores).
- Relatório JSON conforme `reports/schema/report.schema.json`.
- Alvos reais (RAG com LLM, servidor MCP de verdade) e o benchmark Python x Rust.
- Ligar o alvo 3 a um pipeline de eventos real e a um LLM.
