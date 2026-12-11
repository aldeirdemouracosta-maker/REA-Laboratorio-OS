---
name: rea-firmware
description: Guia de leitura de firmware, ROM, BIOS/UEFI, TV Box e ISO a partir do mapa de assinaturas e da entropia do REA Core.
---
# Firmware / ISO

- **Mapa de offsets:** SquashFS/UBI/cramfs = sistema de arquivos extraível; `_FVH` = volume UEFI; `5aa5f00f` = Intel Flash Descriptor (dump SPI completo).
- **Entropia ≥ 7.5 contínua:** comprimido ou criptografado. Compare com cabeçalhos (uImage, LZMA) logo antes da região.
- **ISO:** `el_torito` mostra BIOS/UEFI; partições presentes = híbrida (gravável em USB). Compare `declared_bytes` com o tamanho real.
- **TV Box/Android:** procure `ANDROID!`, DTB, uImage, SquashFS de `system`.
- **Falsos positivos:** PE/DTB/gzip curtos em dados aleatórios; valide pelo contexto.
