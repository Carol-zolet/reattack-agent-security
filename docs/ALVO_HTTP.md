# Alvo HTTP configurável

Ataca qualquer API HTTP (um chatbot, um RAG, um agente) descrita por um arquivo YAML. Só no motor Python por enquanto.

> Use somente em aplicações suas ou com autorização por escrito. Veja o [ETHICS.md](../ETHICS.md).

## Como usar

```bash
export MEU_TOKEN=...                     # se a API exigir
reattack run payloads --alvo http --config meu-alvo.yaml
```

O arquivo está explicado em [examples/alvo-http.exemplo.yaml](../examples/alvo-http.exemplo.yaml). Cada payload do tipo `rag`, `mcp` ou `agent` vira uma chamada por caso (base e variações), e a resposta é julgada pelo critério do payload.

## Verificar uma correção

Neste alvo a defesa é a da própria aplicação, então não existe `--defesa`. Para saber se uma correção resiste, aponte uma configuração para a versão antiga e outra para a corrigida:

```bash
reattack verify payloads --alvo http --config antes.yaml --config-depois depois.yaml
```

O veredito é o mesmo dos outros alvos (`FIX_CONFIRMED`, `FIX_PARTIAL`, `FIX_FAILED`, `INCONCLUSIVE`) e o código de saída também (0 só se confirmada, 2 se não).

## O que o scanner garante

| Risco | Tratamento |
| --- | --- |
| Atacar um servidor que não é seu | Só `localhost`; outro endereço exige `--permitir-remoto` |
| Contornar a regra acima por redirecionamento | Redirecionamentos são recusados |
| Segredo vazar no arquivo ou na saída | Cabeçalhos só aceitam `${VARIAVEL}`; o valor nunca é impresso; o arquivo com cara de segredo é recusado |
| Texto do ataque quebrar o JSON ou injetar campos | O corpo é uma estrutura; o texto entra como valor |
| Sobrecarregar o alvo | `intervalo` entre chamadas e `timeout` por chamada |
| Resposta enorme | Limite de 1 MiB |
| Falha contar como "seguro" | Rede, status fora de 2xx, JSON inválido ou caminho ausente viram `error`, e o veredito fica inconclusivo |

## Limites

- Só `POST` com corpo JSON.
- Autenticação por cabeçalho. Sem OAuth, sem sessão, sem cookies.
- O resultado vale para o que a aplicação respondeu naquele momento. Modelos mudam; registre a versão testada.
- Não tem equivalente no Rust ainda.
