# Roadmap (sugestões futuras)

## Pré-visualização giratória 3D de imagens (turntable)
Origem: sugestão do usuário, a partir de uma folha de turnaround com 8 vistas (0°, 45° … 315°).

**Abordagem recomendada: turntable por quadros (sem WebGL, sem dependências)**
- Entrada: N imagens (ou uma sprite sheet) do mesmo objeto em ângulos igualmente espaçados.
- Um componente `.turntable` mostra o quadro correspondente ao ângulo atual; arrastar com o mouse/toque,
  setas do teclado (esquerda/direita), Home/End e um controle deslizante giram o objeto.
- Rotação automática opcional, desligada por padrão e sempre desligada com `prefers-reduced-motion`.
- Só CSS + um módulo `js/turntable.js` ligado pelo `map.js`; imagens servidas do próprio servidor
  (`img-src 'self'`), sem alterar a CSP. Texto alternativo e `role="img"` com `aria-valuetext` do ângulo.
- Interpolação suave entre quadros (cross-fade) é opcional.

**Onde usar**
- Galeria da topeira engenheira (versões com estados: trabalhando, alerta, feliz).
- Pré-visualização de imagens extraídas de firmware/APK (ícones, recursos), sempre como dados inertes.

**Fora de escopo por ora:** modelos 3D reais (glTF/OBJ) exigem WebGL e um carregador; só entram
se escrito sem dependências e com limites de tamanho, porque o arquivo é conteúdo não confiável.

**Pendências**
- Fornecer os quadros (as imagens não são geradas pelo REA); manter origem e licença registradas.
- Definir tamanho máximo e formatos aceitos (PNG/WebP) e validar o tipo real do arquivo antes de exibir.

## Outras ideias
- Visualizador hexadecimal com regiões coloridas e gráfico de entropia por offset (inspirado no ImHex);
  exige endpoint de leitura somente leitura com os mesmos limites de caminho.
- Tema claro.
- Teste de leitor de tela real e medição de contraste automatizada.
