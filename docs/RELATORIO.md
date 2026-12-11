# Relatório JSON e dashboard

## Gerar

```bash
reattack verify payloads --depois robusta --saida relatorio.json
reattack run payloads --defesa nenhuma --saida relatorio.json
```

Funciona com qualquer alvo (`simulado`, `ollama`, `http`). A saída no terminal e o código de saída não mudam; a flag só grava o arquivo.

## Ver

Abra `dashboard/index.html` no navegador e escolha o arquivo (ou arraste). Mostra o resumo, a faixa "correção confirmada / não confirmada", os achados por severidade e, em cada um, a tabela antes e depois por variante. Exemplos prontos em `reports/exemplos/`.

## O que tem e o que não tem

O relatório guarda: alvo, início, resumo, e por payload a severidade, o mapeamento OWASP, uma evidência curta, a sugestão de correção e o estado de cada variante. O formato está em [reports/schema/report.schema.json](../reports/schema/report.schema.json) e os testes validam os relatórios contra ele.

**Não guarda** a resposta do alvo, cabeçalhos, segredos nem a URL com query ou usuário, porque o relatório é feito para ser compartilhado. Para depurar, rode o alvo à mão.

## Regras que o relatório respeita

- `status` do achado no `verify` é o do ataque base **antes** da correção; o resultado da correção está em `reattack.verdict`.
- Erro de execução nunca vira `safe`: aparece como `error` e deixa o veredito `inconclusive`.
- `summary.correcao_confirmada` só é `true` se **todos** os payloads ficaram `fix_confirmed`.

## Limites

- Só o motor Python grava relatório por enquanto. O Rust ainda não tem `--saida`.
- `started_at` muda a cada execução, então dois relatórios do mesmo scan não são idênticos byte a byte.
- Um relatório por vez no dashboard, sem histórico. Veja a [decisão 006](decisoes/006-dashboard-estatico-sem-dependencias.md).
