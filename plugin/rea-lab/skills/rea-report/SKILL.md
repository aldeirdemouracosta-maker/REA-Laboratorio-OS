---
name: rea-report
description: Modelo de relatório final de engenharia reversa com evidências, hashes e cadeia de custódia.
---
# Relatório

1. **Identificação:** nome, tamanho, MD5/SHA-1/SHA-256, tipo, data, versão do REA Core.
2. **Resumo executivo:** 3–5 linhas e nível de risco (baixo/médio/alto/indeterminado).
3. **Evidências:** tabela achado → fonte (campo/offset/endereço) → severidade.
4. **Hipóteses:** rotuladas, com o que falta para confirmar.
5. **Limitações:** o que não foi analisado.
6. **Integridade:** `read_only` e `integrity_verified` do REA Core.
Grave em `reports/<sha256 curto>.md`.
