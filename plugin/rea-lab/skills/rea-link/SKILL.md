---
name: rea-link
description: Checklist de investigação de links e downloads suspeitos (phishing, droppers, redirecionamentos, certificados).
---
# Links e downloads

- **Lexical (offline):** `@` na URL, IP numérico/ofuscado, IDN/punycode, encurtadores, TLDs abusados, extensão dupla (`.pdf.exe`).
- **Cadeia:** vários redirecionamentos e troca de domínio são sinais fortes; registre cada salto.
- **TLS:** autoassinado, expirado ou emissor inesperado para um site que imita uma marca.
- **Conteúdo:** `Content-Type` ou extensão de documento mas bytes de executável/arquivo = disfarce.
- **HTML:** formulário de senha enviando para outro domínio, iframe oculto, `meta refresh`, JavaScript ofuscado (`eval`, `atob`, blobs base64).
- **Segurança:** o download vai para a quarentena (somente leitura) e nunca é executado; a rede do laboratório é liberada só durante o fetch (`rea-net on` / `off`).
