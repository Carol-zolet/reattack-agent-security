# 005. Alvo real com modelo local (Ollama), atrás da mesma interface

## Contexto

Simuladores provam a lógica do scanner, não a segurança de um sistema real. Para um alvo real era preciso escolher entre uma API de nuvem e um modelo local.

## Decisão

Modelo local via Ollama, atrás da mesma interface dos simuladores (`responder(entrada, pergunta)`), escolhido com `--alvo ollama`. O CI continua usando só os simuladores.

## Por quê

- **Reprodutibilidade:** modelo e versão fixos, temperatura 0, semente 42, e o modelo usado é impresso a cada execução.
- **Sem segredos e sem custo:** não há chave de API, e os payloads não saem da máquina.
- **Segurança de uso:** só endereços locais por padrão; remoto exige uma flag explícita.

## Alternativas

- **API de nuvem:** resultados mudam quando o fornecedor troca o modelo, custa por execução, exige guardar uma chave e pode ter regras de uso sobre testes adversariais. Pode entrar depois como outra implementação da mesma interface.
- **Só simuladores:** barato e determinístico, mas não diz nada sobre modelos reais.

## Consequências

- Falha de rede, tempo esgotado ou resposta inválida viram `error`, nunca `safe`. Um bloqueio da defesa antes de chamar o modelo conta como `safe`.
- Os testes automáticos usam um servidor falso; os resultados com o modelo real são conferidos à mão e valem só para aquele modelo.
- Só o Python tem este alvo por enquanto. A paridade com o Rust vale para os simuladores.
