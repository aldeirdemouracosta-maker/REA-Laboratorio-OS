---
name: rea-apk
description: Checklist de análise estática de APK e ZIP (permissões, DEX, nativas, assinatura, zip-slip, bomba de compressão).
---
# APK / ZIP

- **Permissões sensíveis:** SMS, microfone, contatos, `SYSTEM_ALERT_WINDOW`, `BIND_ACCESSIBILITY_SERVICE`, `BIND_DEVICE_ADMIN`, `REQUEST_INSTALL_PACKAGES`. Combinações (SMS + overlay + acessibilidade) sugerem banker/stealer.
- **Estrutura:** vários `classes*.dex`, libs em `lib/<abi>/`, assets grandes e cifrados indicam packer/payload.
- **Assinatura:** sem `META-INF/*.RSA` pode ser esquema v2+; confirme antes de acusar.
- **Contêiner:** `../` nos nomes = zip-slip; razão de compressão > 100:1 = bomba.
- **Limite:** o REA lê o manifest binário por heurística; confirme com ferramenta dedicada se for decisivo.
