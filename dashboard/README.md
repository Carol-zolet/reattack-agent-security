# Dashboard

Página estática (`index.html`) que abre um relatório JSON do `reattack` e mostra o resumo, os achados por severidade e o antes e depois por variante. Sem build e sem dependências: abra no navegador e escolha o arquivo.

```bash
reattack verify payloads --depois ingenua --saida relatorio.json
# abra dashboard/index.html e escolha relatorio.json
```

Nada sai do navegador: a página não faz requisições e mostra o texto do relatório só com `textContent`. Detalhes em [docs/RELATORIO.md](../docs/RELATORIO.md) e na [decisão 006](../docs/decisoes/006-dashboard-estatico-sem-dependencias.md).

Ainda não tem: histórico entre execuções e grafo de cadeia de ataque (fase 2).
