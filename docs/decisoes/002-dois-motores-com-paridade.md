# 002. Dois motores (Python e Rust) com paridade checada no CI

## Contexto

O MVP nasceu em Python para validar a ideia rápido. O motor em Rust existe para o disparo concorrente de muitos casos contra alvos lentos (rede, LLM).

## Decisão

Manter os dois, com um contrato único: mesmos payloads, mesma regra de veredito, mesma saída da CLI e mesmo código de saída. O CI executa os dois e compara.

## Alternativas

- **Só Python:** mais simples, mas sem o ganho de concorrência segura e sem o argumento de regex de tempo linear.
- **Só Rust:** mais lento para iterar no começo, quando o formato ainda muda.
- **Reescrever e abandonar o Python:** perderia a referência executável que serve de especificação.

## Consequências

- Toda mudança de comportamento precisa ser feita nos dois, e o CI acusa se esquecer.
- O Python vira a especificação de referência; o Rust vira a versão para escala.
- O benchmark só será honesto com alvos reais, porque o simulador responde em microssegundos.
