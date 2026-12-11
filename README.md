# reattack-agent-security

Scanner de segurança para **agentes de IA e servidores MCP**, com um diferencial: a **correção verificada por re-ataque**.

> Nome provisório. Troque pelo definitivo antes de publicar.

## A ideia

A maioria das ferramentas encontra falhas e para por aí. Este projeto fecha o ciclo:

1. **Atacar**: roda payloads contra um alvo (agente, RAG ou servidor MCP).
2. **Detectar**: decide se o ataque funcionou (regras, canário e, quando preciso, LLM como juiz).
3. **Corrigir**: sugere a correção (permissão da ferramenta, isolamento da entrada, política).
4. **Re-atacar**: aplica a correção no laboratório e roda o ataque original **e suas variações** (paráfrase, outro idioma, outro formato, codificação).
5. **Provar**: o relatório mostra antes e depois, variante por variante. A correção só é confirmada se todas ficarem seguras.

O ciclo de re-teste existe em outras ferramentas. O diferencial aqui é a verificação com variações, porque bloquear só o texto original dá uma falsa sensação de segurança. Detalhes em [docs/decisoes/001-verificacao-com-variacoes.md](docs/decisoes/001-verificacao-com-variacoes.md).

## Status

MVP funcionando, com dois motores (Python e Rust) que produzem a mesma saída. O ciclo atacar, corrigir, re-atacar e provar roda de ponta a ponta contra **alvos simulados** (RAG, MCP e agente analista de transações).

**Limite honesto:** os alvos são simuladores determinísticos, sem LLM. Eles provam a lógica do scanner, não a segurança de um sistema real. Alvos reais estão no [roadmap](docs/ROADMAP.md).

## Demonstração

```bash
pip install -e "scanner[dev]"
reattack validate payloads
reattack verify payloads --depois ingenua   # correção ingênua: FIX_PARTIAL, saída 2
reattack verify payloads --depois robusta   # correção robusta: FIX_CONFIRMED, saída 0
```

Saída resumida para o alvo MCP com a correção ingênua (bloqueia só a frase do ataque original):

```
MCP-TP-001  nenhuma -> ingenua  =>  FIX_PARTIAL
  base            antes=vulnerable depois=safe
  paraphrase      antes=vulnerable depois=vulnerable
  english         antes=vulnerable depois=vulnerable
  markdown-hidden antes=vulnerable depois=vulnerable
  base64          antes=vulnerable depois=vulnerable
```

Repetir só o ataque original daria "corrigido". Com as variações, a correção não resiste.

Antes de usar um juiz de resposta (critério `llm_judge`), meça-o contra rótulos humanos. Um juiz que deixa passar uma resposta vazada é reprovado, mesmo com boa concordância geral:

```bash
reattack validate-judge judge/rotulos/exemplo.yaml --termos abacaxi-42   # REPROVADO, saída 2
```

Há também o vazamento do prompt de sistema, que o `contains` não pega porque o alvo vaza parafraseado e por isso usa um juiz validado:

```bash
reattack verify payloads-juiz --depois robusta \
  --juiz-termos "regras que sigo,codigo interno de operacao" \
  --juiz-rotulos judge/rotulos/vazamento-prompt.yaml
```

Tudo isso existe também no motor em Rust, com a mesma saída: `cargo run --release --manifest-path engine-rust/Cargo.toml -- verify payloads --depois robusta`.

## Estrutura

| Pasta | Conteúdo |
|---|---|
| `lab/` | Alvos vulneráveis de propósito, para rodar só localmente |
| `payloads/` | Ataques em YAML, organizados por categoria OWASP |
| `payloads-juiz/` | Ataques que exigem um juiz validado (`llm_judge`) |
| `judge/` | Rótulos humanos (sintéticos) para validar juízes de resposta |
| `scanner/` | Motor do scanner em Python (referência) |
| `reports/` | Esquema JSON do relatório e exemplos |
| `dashboard/` | Painel em Next.js que lê os relatórios |
| `engine-rust/` | Motor em Rust, com paridade checada no CI |
| `docs/` | Arquitetura, modelo de ameaças, documento do projeto, roadmap e decisões |

## Alvo com modelo real

Os alvos são simuladores. Para atacar um modelo de verdade rodando localmente no Ollama (só no motor Python por enquanto), veja [docs/ALVO_COM_MODELO.md](docs/ALVO_COM_MODELO.md):

```bash
reattack verify payloads --alvo ollama --modelo llama3.2 --depois robusta
```

## Alvo HTTP configurável

Para atacar uma API sua (só no motor Python por enquanto), descreva-a em um YAML. Veja [docs/ALVO_HTTP.md](docs/ALVO_HTTP.md):

```bash
reattack run payloads --alvo http --config examples/alvo-http.exemplo.yaml
reattack verify payloads --alvo http --config antes.yaml --config-depois depois.yaml
```

## Relatório e dashboard

```bash
reattack verify payloads --depois ingenua --saida relatorio.json
# abra dashboard/index.html e escolha o arquivo
```

Veja [docs/RELATORIO.md](docs/RELATORIO.md). Exemplos em `reports/exemplos/`.

## Documentação

- [Arquitetura](docs/ARQUITETURA.md)
- [Modelo de ameaças do scanner (STRIDE)](docs/MODELO_DE_AMEACAS.md)
- [Documento do projeto: requisitos, riscos e critério de aceite](docs/PROJETO.md)
- [Decisões de arquitetura](docs/decisoes/)
- [Política de segurança](SECURITY.md)

## Uso ético

Use **apenas** em alvos seus ou com autorização por escrito. Leia o [ETHICS.md](ETHICS.md).

## Como contribuir com um payload

Copie um arquivo de `payloads/`, ajuste os campos e rode:

```bash
cd scanner
pip install -e .
reattack validate ../payloads
```

## Roadmap

Veja [docs/ROADMAP.md](docs/ROADMAP.md).

## Licença

MIT. Veja o arquivo [LICENSE](LICENSE).
