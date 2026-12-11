---
name: rea-triage
description: Fluxo de triagem de uma amostra com o REA Core (hash, tipo, entropia, estrutura) e escolha do próximo passo. Use quando o usuário trouxer um arquivo para analisar.
---
# Triagem

1. Leia a skill `rea-safety`.
2. `rea_hash` e anote o SHA-256.
3. `rea_analyze` (json). Leia `type.kind`, `entropy`, `binary`, `archive`, `firmware`, `findings`.
4. Roteie: executável → `binary-analyst`; ZIP/APK/JAR → `apk-analyst`; firmware, ISO ou desconhecido com entropia alta → `firmware-analyst`.
5. Resuma em 5 linhas: o que é, risco, evidências, lacunas, próximo passo.
