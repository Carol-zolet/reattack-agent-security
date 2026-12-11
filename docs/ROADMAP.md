# Roadmap

Posicionamento: **re-ataque com variações para provar que a correção resiste**. O ciclo de re-teste em si já existe em outras ferramentas (Promptfoo, mcpscan, mcpaudit), então o diferencial é a verificação robusta, o foco em agentes e MCP, o laboratório didático e o relatório em português. Veja [a decisão 001](decisoes/001-verificacao-com-variacoes.md).

## Fase 0: laboratório
- [x] Alvo 1 (simulado): RAG vulnerável determinístico com 3 defesas (`nenhuma`, `ingenua`, `robusta`). Falta trocar por um RAG real com LLM, baseado no Tea-Courses-Rag.
- [x] Alvo 2 (simulado): servidor MCP com descrição de ferramenta envenenada e defesa por pinning de hash. Falta um servidor MCP real.
- [x] Alvo 3 (simulado): agente analista de transações vindas de um stream, com injeção em campo de texto livre (`merchant`, `location`) e defesa por validação na borda. Falta ligar a um pipeline real (Kafka) e a um LLM.
- [ ] Estudar Garak, PyRIT, Promptfoo, mcpscan e mcpaudit e anotar o que falta.

## Fase 1: MVP em Python
- [x] Carregar e validar payloads YAML (`reattack validate`).
- [x] Variações por payload (`paraphrase`, `language`, `formatting`, `encoding`) e expansão em casos.
- [x] Regra de veredito da correção (`fix_confirmed`, `fix_partial`, `fix_failed`, `inconclusive`).
- [x] Famílias com payload: injeção direta e indireta (RAG e campo de transação), tool poisoning (MCP) e vazamento do prompt de sistema (`payloads-juiz/`, critério `llm_judge`).
- [ ] Detector por regra e canário.
- [x] Relatório JSON com severidade, evidência e mapeamento OWASP (`--saida`), validado pelo schema nos testes. Veja [RELATORIO.md](RELATORIO.md).

## Fase 2: produto
- [x] Ciclo atacar, corrigir, re-atacar (base e variações) e provar, contra o alvo simulado (`reattack run` e `reattack verify`).
- [ ] Sugestão de política de execução (permissões e isolamento de ferramentas), e não só ajuste de prompt.
- [x] Dashboard com o antes e depois por variante, como página estática sem dependências ([decisão 006](decisoes/006-dashboard-estatico-sem-dependencias.md)).
- [ ] Dashboard com histórico e comparação entre execuções (aí sim, com servidor).
- [ ] GitHub Actions que reprova o build em falha crítica.
- [x] Pinning de descrição de ferramenta MCP (defesa `robusta` do alvo 2).
- [ ] Grafo de cadeia de ataque.
- [ ] Limite de tamanho e de tempo para regex no motor Python (ReDoS).
- [x] Validação de juiz contra rótulos humanos: kappa de Cohen e zero falso seguro (`reattack validate-judge`, [decisão 004](decisoes/004-juiz-validado-antes-de-usar.md)).
- [x] Critério `llm_judge` ligado ao `run` e ao `verify`, só com juiz validado (Python).
- [x] Alvo com modelo real via Ollama (`--alvo ollama`), só no Python, com servidor falso nos testes. Falta rodar e registrar resultados com um modelo de verdade. Veja [docs/ALVO_COM_MODELO.md](ALVO_COM_MODELO.md).
- [x] Alvo HTTP configurável (`--alvo http --config`), só no Python, com aplicação falsa nos testes. Veja [docs/ALVO_HTTP.md](ALVO_HTTP.md).
- [ ] Portar os alvos com modelo e HTTP, e o `--saida`, para o Rust (e só então o benchmark Python x Rust).
- [ ] Um juiz com LLM de verdade, um payload que o use e um conjunto de rótulos maior (várias pessoas rotulando).
- [x] Validação de juiz e critério `llm_judge` portados para o Rust, com paridade de saída, stderr e código de saída checada no CI.

## Fase 3: divulgação
- [ ] README com GIF de demonstração e aviso ético.
- [ ] Comparativo honesto com as ferramentas existentes.
- [ ] Posts do processo ("aprendendo em público").

## Versão 2: motor em Rust
- [x] Núcleo portado: carga e validação de payloads, expansão de variações, regra de veredito e CLI `validate`.
- [x] CI com fmt, clippy, testes e checagem de paridade com o motor em Python.
- [x] Disparo concorrente com tokio (`run` e `verify` portados, com paridade checada no CI), nos alvos RAG, MCP e agente.
- [ ] Mesmos payloads YAML, mesma regra de veredito e mesmo formato de relatório.
- [ ] Benchmark comparando com o motor em Python (só com alvos reais, veja `engine-rust/README.md`).
