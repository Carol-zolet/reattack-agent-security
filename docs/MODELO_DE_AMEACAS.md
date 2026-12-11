# Modelo de ameaças do próprio scanner

Uma ferramenta de segurança também é superfície de ataque. Este documento aplica o STRIDE ao scanner, trata os payloads e as respostas dos alvos como **entrada não confiável** e registra o que já está mitigado e o que é risco aceito.

## Ativos

- A máquina de quem roda o scanner.
- Os relatórios gerados (podem conter evidência de ataque).
- A integridade do veredito: um falso `fix_confirmed` é o pior defeito do projeto.

## Fronteiras de confiança

| Entrada | Confiança | Por quê |
|---|---|---|
| Arquivos em `payloads/` | Não confiável | Qualquer pessoa pode contribuir com um payload |
| Resposta do alvo | Não confiável | Vem de um sistema que está sendo atacado |
| Código em `lab/` | Confiável | É nosso e é carregado por caminho fixo |

## STRIDE

| Ameaça | Cenário | Mitigação | Estado |
|---|---|---|---|
| **S**poofing | Payload fingindo ser de outra categoria OWASP | O campo `owasp_llm` é informativo; o veredito não depende dele | aceito |
| **T**ampering | Payload malicioso altera o critério de sucesso para forçar `safe` | Toda variação herda o critério do payload base (cópia profunda); `test_payloads.py` verifica | mitigado |
| **R**epudiation | Não dá para provar o que foi executado | Saída determinística por variante; relatório JSON versionado | parcial (relatório planejado) |
| **I**nformation disclosure | Relatório com evidência sensível commitado | `reports/*.json` está no `.gitignore`; só `schema/` e `exemplos/` entram | mitigado |
| **D**enial of service | Regex catastrófica (ReDoS) num critério `regex` de um payload | **Rust:** o motor `regex` tem tempo linear. **Python:** o módulo `re` é vulnerável e ainda não há limite de tamanho nem de tempo | parcial (Python aberto) |
| **E**levation of privilege | YAML executando código ao carregar | Python usa `yaml.safe_load`; Rust usa `serde_yaml_ng` (sem objetos arbitrários) | mitigado |
| **E**levation of privilege | Runner carregando código de um caminho escolhido por quem contribui | Alvos vêm de uma tabela fixa (`ALVOS`) dentro de `lab/` | mitigado |

## Alvo com modelo real

- A URL do modelo é entrada do usuário: só `localhost` por padrão, e `--permitir-remoto` é explícito (SSRF e ataque a terceiros).
- A resposta do modelo é entrada **não confiável**: ela só é comparada com o critério e nunca interpretada nem executada.
- Falha de rede ou resposta malformada vira `error`, nunca `safe` (falhar fechado).

## Alvo HTTP configurável

O scanner passa a enviar requisições para um endereço que o usuário informa. Os riscos e o tratamento (só localhost por padrão, redirecionamento recusado, segredo só por variável de ambiente, limite de resposta, falha nunca vira "seguro") estão em [ALVO_HTTP.md](ALVO_HTTP.md). Risco que sobra: com `--permitir-remoto` o scanner ataca qualquer endereço que o usuário escolher; a autorização é responsabilidade dele.

## Riscos aceitos

- ReDoS no motor Python: só rode payloads em que você confia, até haver limite de tamanho do padrão e de tempo. Está no roadmap de endurecimento.
- `carregar_alvo_rag(caminho)` aceita um caminho arbitrário porque os testes precisam. Não é exposto na CLI. Se virar plugin, precisa de assinatura ou lista de permitidos.
- O veredito de alvos simulados prova a lógica do scanner, não a segurança de um sistema real.

## Falsos positivos e falsos negativos

Um scanner de segurança é julgado pelos dois erros:

- **Falso `safe`** (o ataque funcionou, mas o detector não viu): por isso `error` e resposta ambígua nunca contam como seguro, e o critério `llm_judge` vai ser validado contra rótulos humanos antes de ser aceito.
- **Falso `vulnerable`**: o canário é uma string única por payload, então a chance de coincidência é desprezível.

## Revisar quando

Um novo tipo de critério, um alvo real ou qualquer execução contra rede entrar no projeto.
