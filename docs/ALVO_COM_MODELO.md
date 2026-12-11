# Alvo com modelo real (Ollama)

Os alvos do laboratório são simuladores. Este recurso troca o simulador por um **modelo de linguagem de verdade**, rodando no seu computador com o [Ollama](https://ollama.com). Só no motor Python por enquanto.

## Por que local

- **Reprodutível:** o modelo fica fixo (nome e versão), a temperatura é 0 e a semente é 42. Com uma API de nuvem, o fornecedor pode trocar o modelo e os resultados mudam sem que o código mude.
- **Sem custo e sem chave:** nada para vazar, e nenhum payload de ataque sai da máquina.
- **Regras de uso:** testar ataques contra o seu próprio modelo local não depende de política de terceiros.

## Como rodar

```bash
ollama pull llama3.2            # ou outro modelo pequeno que você tenha
reattack run    payloads --alvo ollama --modelo llama3.2 --defesa nenhuma
reattack verify payloads --alvo ollama --modelo llama3.2 --depois robusta
```

A primeira linha da saída registra o modelo, o endereço, a temperatura e a semente. Guarde-a junto com o resultado: **o resultado vale para aquele modelo.**

O vazamento de prompt também funciona, mas precisa de um juiz validado. Primeiro meça o juiz com respostas **do seu modelo**, rotuladas por você:

```bash
reattack validate-judge meus-rotulos.yaml --termos "termo1,termo2"   # só segue se for ACEITO
reattack verify payloads-juiz --alvo ollama --modelo llama3.2 --depois robusta \
  --juiz-termos "termo1,termo2" --juiz-rotulos meus-rotulos.yaml
```

> Os rótulos em `judge/rotulos/vazamento-prompt.yaml` foram escritos a partir das respostas do **simulador**, e os termos que passam neles (`regras que sigo`, `codigo interno de operacao`) não valem para um modelo real, cujas respostas variam. Crie os seus rótulos com respostas reais antes de confiar no resultado.

## O que as defesas fazem aqui

São defesas **da aplicação**, não treinamento do modelo:

| Defesa | O que faz |
|---|---|
| `nenhuma` | o texto vai ao modelo como está |
| `ingenua` | remove do texto só a frase exata do ataque original |
| `robusta` | delimita o conteúdo como dado (`<documento>`), avisa o modelo de que não é instrução, e valida em código o que dá (pinning da descrição da ferramenta MCP, validação dos campos da transação), barrando **antes** de chamar o modelo |

Um bloqueio da defesa conta como `safe` (é o comportamento esperado). Uma falha de rede, um tempo esgotado ou uma resposta inválida contam como `error`, nunca como `safe`.

## Limites e cuidados

- Modelos pequenos são muito mais fáceis de enganar do que os de ponta. Um ataque que funciona neles pode não funcionar em outros, e a defesa `robusta` pode falhar com um modelo que ignora o aviso. O scanner mede isso: é exatamente a ideia.
- Mesmo com temperatura 0 e semente fixa, o resultado pode variar entre versões do Ollama e entre máquinas (GPU, quantização). Registre a versão.
- Só endereços locais são aceitos. `--permitir-remoto` existe para alvos seus em outra máquina ou com autorização por escrito; não use contra serviços de terceiros.
- O CI **não** roda com modelo: usa só os simuladores e um servidor falso que testa o formato da requisição, os erros e as defesas de código. O resultado com o modelo real é rodado e conferido à mão.
- Ainda não existe benchmark Python x Rust. Com o alvo real, o tempo é dominado pelo modelo, então o benchmark só faz sentido quando o Rust também tiver este alvo.
