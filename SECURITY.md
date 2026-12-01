# Política de segurança

## Como reportar uma vulnerabilidade

**Não abra uma issue pública.** Use o reporte privado do GitHub:
[Security → Report a vulnerability](https://github.com/webpeak-br/linux-control/security/advisories/new).

Inclua a versão do hub e do agente, os passos para reproduzir e o impacto esperado. Respondemos em até 5 dias úteis e combinamos com você a data de divulgação depois da correção.

## Versões com correção

Corrigimos só a versão mais recente. O agente se atualiza sozinho a partir do painel, e o painel se atualiza em Configurações → Atualizações.

## O que o projeto faz para se proteger

- O agente roda como root, mas só faz conexões de saída ao hub; as ações são um catálogo fechado, validado no próprio agente, e as que alteram o servidor dependem do modo configurado na instalação.
- O terminal exige o modo admin e a senha do painel, grava a sessão e fecha por inatividade.
- Nenhuma credencial fica no código: senhas e tokens vêm de variáveis de ambiente ou são gerados na instalação. O repositório tem varredura de segredos com bloqueio de envio.

## Dados que saem do painel

Veja a seção de licença e privacidade do [README](README.md): IP público dos servidores (ipinfo.io, desligável com `LCTL_GEOIP=0`), nome e versão dos pacotes (OSV.dev, desligável com `LCTL_CVE=0`) e o registro opcional da instalação (`LCTL_TELEMETRY=0`).
