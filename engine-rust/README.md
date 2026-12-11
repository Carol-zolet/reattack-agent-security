# Motor em Rust

Reescrita do núcleo do scanner em Rust. O motor em Python (`scanner/`) continua como referência: os dois precisam produzir o mesmo resultado.

## Estado

| Parte | Python | Rust |
|---|---|---|
| Carregar e validar payloads YAML | feito | feito |
| Expandir variações em casos | feito | feito |
| Regra de veredito da correção | feito | feito |
| CLI `validate`, `run` e `verify` | feito | feito |
| Alvo 1 simulado (3 defesas) | feito | feito |
| Detector de sucesso (`contains`, `regex`) | feito | feito |
| Disparo concorrente (tokio, `JoinSet`) | não | feito |
| Alvo 2 simulado (MCP, pinning) | feito | feito |
| Alvo 3 simulado (agente analista) | feito | feito |
| Critério `llm_judge` com juiz validado | feito | feito |
| `validate-judge` (kappa e falso seguro) | feito | feito |
| Relatório JSON | não | planejado |

## Regras da migração

- Lê os mesmos payloads YAML de `payloads/`.
- Aplica a mesma regra de veredito ([decisão 001](../docs/decisoes/001-verificacao-com-variacoes.md)).
- Gera o mesmo formato de relatório de `reports/schema/report.schema.json`.
- O CI roda `validate`, `run` e `verify` nos dois motores e falha se a saída ou o código de saída divergir.
- Entrega, no fim, um benchmark comparando com o motor em Python.

## Usar

```bash
cd engine-rust
cargo test
cargo run -- validate ../payloads
cargo run -- verify ../payloads --depois ingenua   # PARCIAL (saída 2)
cargo run -- verify ../payloads --depois robusta   # CONFIRMADA (saída 0)
```

## Sobre o benchmark

O alvo atual é um simulador que responde em microssegundos, então comparar Python e Rust agora só mediria a inicialização dos processos. O benchmark só faz sentido com alvos reais (RAG com LLM, servidor MCP), onde a espera pela rede domina e a concorrência faz diferença.

## Estrutura

- `src/model.rs`: payloads, validação, carga e `expand`.
- `src/verdict.rs`: `fix_verdict`.
- `src/alvo.rs`: alvo 1 simulado, portado de `lab/rag-vulneravel/alvo_rag.py`.
- `src/runner.rs`: disparo concorrente dos casos (um `tokio::spawn` por variante, resultados na ordem da expansão) e `verificar_correcao`.
- `src/main.rs`: CLI (clap).
