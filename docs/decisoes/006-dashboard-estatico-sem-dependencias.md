# 006. Dashboard como uma página estática, sem framework

## Contexto

O roadmap previa um dashboard em Next.js. O relatório JSON (`--saida`) já existe e precisa de um jeito de ser lido por quem não quer abrir o arquivo à mão.

## Decisão

Uma única página `dashboard/index.html`, em JavaScript puro, que abre o relatório pelo seletor de arquivo ou arrastando. Sem build, sem `npm`, sem servidor.

## Por quê

- **Superfície de ataque:** um scanner de segurança com centenas de dependências de front-end é um mau exemplo. Aqui são zero.
- **Dado sensível fica local:** a página não faz requisição nenhuma (CSP com `connect-src 'none'`) e o relatório nunca sai do navegador.
- **Entrada não confiável:** o relatório pode vir de outra pessoa. Todo texto entra por `textContent`, e as classes de cor vêm de uma lista fixa. Testado com um relatório com HTML e script injetados.
- **Funciona em qualquer lugar:** abre por duplo clique, até em `file://`.

## Alternativas

- **Next.js:** melhor para histórico, login, comparação entre execuções e vários usuários. Vale quando houver servidor e armazenamento, não antes.

## Consequências

- Sem histórico: um relatório por vez. Comparar duas execuções fica para depois.
- A CSP precisa de `'unsafe-inline'` para o script, porque a página é um arquivo só. O risco é baixo pelo uso exclusivo de `textContent`, mas é uma troca consciente.
- Testado à mão em Chrome headless. Não há teste automático de navegador no CI ainda.
