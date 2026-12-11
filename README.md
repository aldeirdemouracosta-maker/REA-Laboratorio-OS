# REA-Laboratorio OS

Portable Reverse Engineering Laboratory

## Objetivo

Distribuicao Linux Live USB para engenharia reversa
automatizada, desenvolvida principalmente em Go.

## Recursos planejados

- REA Core em Go
- Interface grafica com mascote topeira engenheira
- REA Chat e Full REA
- Suporte a Ollama, llama.cpp e LM Studio
- Integracao com Ghidra e REA MCP
- Analise de BIOS, firmware e drivers
- Analise de ROMs, ISOs e TV Boxes
- Analise de aplicativos, videos e ZIPs
- Investigacao de links e arquivos da internet
- Relatorios com evidencias e hashes

## Seguranca

Analises somente leitura por padrao.
Arquivos originais devem ser preservados.

## Estado

Fase inicial de desenvolvimento.
ISO ainda nao compilada.

## REA Core (CLI)

```bash
go build -o rea ./cmd/rea
./rea analyze -format md -o relatorio.md amostra.bin
./rea analyze -format json amostra.bin
./rea hash amostra.bin
go test ./...
```

Implementado: hashes MD5/SHA-1/SHA-256, identificação por assinatura
(ELF, PE, ISO, ZIP, firmware etc.), entropia, extração de strings e
relatório JSON/Markdown. O arquivo é aberto somente leitura e re-hasheado
ao final para provar que não foi alterado.

## Ghidra e MCP

```bash
export GHIDRA_HOME=/opt/ghidra
./rea ghidra amostra.bin          # funções, imports e strings em JSON
./rea mcp -root /amostras         # servidor MCP (stdio) restrito a /amostras
```

O Ghidra roda em modo headless, com `-readOnly -deleteProject` e projeto
temporário. O servidor MCP expõe `rea_analyze`, `rea_hash` e `rea_ghidra`;
com `-root`, só aceita arquivos dentro dos diretórios indicados (symlinks
são resolvidos antes da checagem).

Exemplo de configuração em um cliente MCP:

```json
{"mcpServers": {"rea": {"command": "/caminho/rea", "args": ["mcp", "-root", "/amostras"]}}}
```

## REA Chat (Ollama, llama.cpp, LM Studio)

```bash
./rea llm detect                       # procura servidores locais
./rea chat amostra.bin                 # triagem + conversa (backend automático)
./rea chat -backend lmstudio -model qwen2.5 amostra.bin
```

Endereços padrão: Ollama `:11434` (API nativa), llama.cpp `:8080` e
LM Studio `:1234` (API compatível com OpenAI). Por segurança só aceita
servidores locais (loopback); use `-allow-remote` para liberar outro host.
O relatório vai ao modelo marcado como dado não confiável, para reduzir
prompt injection vinda da própria amostra.

### Ferramentas no chat

O `rea chat` deixa o modelo local pedir `rea_hash`, `rea_analyze` e `rea_ghidra`
(protocolo em texto `<tool>{...}</tool>`, funciona com qualquer modelo). As
ferramentas são as mesmas do servidor MCP e só enxergam a pasta da amostra
(ou os `-root` informados). `rea_ghidra` pede confirmação (`-yes` libera);
`-no-tools` desativa tudo. Máximo de 6 chamadas por pergunta; resultados são
enviados ao modelo como dado não confiável.

## Claude Code: agentes, skills e plugin

`plugin/rea-lab` traz agentes (`re-triager`, `apk-analyst`, `firmware-analyst`,
`binary-analyst`, `report-writer`), skills (`rea-safety`, `rea-triage`,
`rea-apk`, `rea-firmware`, `rea-report`) e comandos (`/rea-lab:triage`,
`/rea-lab:report`). O marketplace está em `.claude-plugin/` e o MCP em
`.mcp.json`. Instale o binário no PATH (`go install ./cmd/rea`) e use
`/plugin marketplace add .` seguido de `/plugin install rea-lab@rea-laboratorio`.

## ISO Live USB

Base Debian 13 (trixie), amd64, híbrida BIOS+UEFI, gerada com `live-build`.

```bash
make iso-docker          # em qualquer Linux com Docker (usa --privileged)
# ou, em Debian/Ubuntu como root:
sudo iso/build.sh
make rea && make verify ISO=out/rea-laboratorio-os-<versao>-amd64.iso
sudo dd if=out/*.iso of=/dev/sdX bs=4M status=progress conv=fsync   # confira o /dev/sdX!
```

O que a imagem traz: `rea` estático em `/usr/local/bin`, binwalk, apktool,
7z, squashfs-tools, JRE 21, o plugin em `/usr/share/rea/plugin`, pastas
`/samples` e `/reports`.

Padrões de segurança do laboratório:
- **sem rede**: nftables bloqueia toda saída; `rea-net on|off|status` controla;
- **discos internos somente leitura** no kernel (`rea-readonly-disks`), exceto a mídia live;
- boot sem persistência: nada é gravado no pendrive.

Ghidra é opcional e só entra com hash conferido:
`REA_GHIDRA_URL=... REA_GHIDRA_SHA256=... make iso-docker` (sem o hash o build falha).
Modelos locais (Ollama/llama.cpp/LM Studio) não vão na ISO; ficam a cargo do usuário.
`iso/verify.sh` usa o próprio REA Core para checar a ISO (SHA-256, El Torito BIOS+UEFI, híbrida).
`iso/test-qemu.sh` faz um teste de boot no QEMU.

## Interface gráfica (topeira engenheira)

```bash
./rea gui -root ./samples        # imprime a URL (com token) e abre o navegador
```

Servidor local só em loopback, com token aleatório por execução, checagem de
`Host` (anti DNS-rebinding), cabeçalho anti-CSRF e CSP estrita; todo texto
vindo da amostra ou do modelo é inserido com `textContent` (sem XSS).
A página tem: lista/envio de amostras (o arquivo enviado é uma cópia
somente leitura, nunca sobrescreve), resumo com hashes e entropia, detalhes
de ELF/PE, ZIP/APK e firmware, strings, exportação `.md`, Ghidra sob
demanda e o chat REA com ferramentas. A topeira reage ao estado: cavando
(analisando), alerta (achados) e feliz (concluído).
Na ISO, o login no tty1 abre tudo em tela cheia (`rea-kiosk`).

## Avisos do sistema (pós-instalação)

A interface mostra um sino "Avisos" e `rea notices` imprime o mesmo no terminal.
Os avisos são calculados no momento, então somem sozinhos quando o problema é
resolvido: modelos de IA ausentes (não vão na ISO), servidor de IA sem modelo,
Ghidra não instalado, sessão sem persistência, rede bloqueada por padrão e
nenhuma amostra ainda. Cada aviso pode ser dispensado (fica salvo no navegador).

## Investigação de links e downloads

```bash
./rea url 'hxxps://exemplo[.]com/arquivo.pdf.exe'       # offline: nada de rede
./rea url -fetch https://exemplo.com/x                   # baixa para ./quarantine e analisa
```

- Análise lexical (offline): `@` na URL, IP numérico/ofuscado, IDN/punycode, encurtadores, extensão dupla; mostra a URL defangada.
- `-fetch`: proteção SSRF (bloqueia IPs privados/loopback/metadata mesmo após DNS e em cada redirecionamento), sem proxy, sem cookies, limite de tamanho, redirecionamentos registrados, TLS inspecionado, HTML analisado estaticamente (sem executar JS) e o arquivo vai para uma **quarentena somente leitura** com nome = hash.
- Cruza o tipo declarado pelo servidor com os bytes reais (ex.: “PDF” que é um executável).
- Ferramentas MCP `rea_url_check` (offline) e `rea_url_fetch` (pede aprovação) e aba **Link** na interface. Na ISO a rede é bloqueada: use `rea-net on` só durante o download.

## Regras YARA

Motor de regras compatível com um subconjunto do YARA, em Go puro, já embutido na análise:

```bash
./rea rules list                          # regras embutidas
./rea rules check minhas.yar              # valida regras suas
./rea analyze -rules ./minhas-regras amostra.bin   # (ou REA_RULES_DIR=dir1:dir2)
```

Suportado: strings de texto (`nocase`, `wide`, `ascii`, `fullword`), hexadecimais com `??` e saltos `[n-m]`,
regex `/…/`, e condições com `and/or/not`, comparações, `filesize` (KB/MB), `#contagem`, `$a at N`,
`uint8/16/32[be](off)`, `any/all/N of them|($a*, $b)`. Não suportado: módulos (`pe`, `math`), `import`,
alternativas em hex, `for … of`. As regras embutidas são **indicadores de comportamento**, não assinaturas de famílias,
e foram ajustadas contra ~1500 arquivos reais do sistema para reduzir falsos positivos; todo acerto exige revisão humana.

## Extração segura (`rea extract`)

```bash
rea extract [-o destino] [-offset 0x10000] [-format auto|zip|tar|squashfs] <arquivo>
```

Desempacota ZIP, tar/tar.gz (nativo, Go) e SquashFS (via `unsquashfs`, dentro de `unshare -rn` quando disponível) numa pasta isolada, por padrão `./extracted/<hash>-<offset>`.

- Bloqueia path traversal, caminhos absolutos e nomes duplicados.
- Nunca cria symlinks, hardlinks, dispositivos ou setuid; os destinos de links só são registrados no manifesto.
- Arquivos saem somente leitura (0400) com SHA-256 no manifesto.
- Limites de arquivos, tamanho total e tamanho por arquivo. Ao estourar, devolve resultado parcial marcado como truncado.
- O original nunca é alterado. Nada extraído é executado.
- Ferramenta MCP `rea_extract` (exige confirmação no chat/agente).

Limitações: UBI/JFFS2/CramFS ainda não são extraídos. SquashFS real depende de `squashfs-tools` e foi testado só com runner simulado.

## Persistência opcional

Por padrão nada é gravado: relatórios e amostras somem ao desligar. Para guardar o diretório de trabalho (`/home/user`):

```bash
sudo rea-persist            # cria UMA partição "persistence" no espaço livre do pendrive
sudo rea-persist --encrypt  # idem, com LUKS (pede senha)
```

O script só age no disco da própria mídia live (removível/USB), exige confirmação (`SIM`), não apaga nada existente e nunca mexe em discos internos ou analisados. Reinicie com o parâmetro de boot `persistence`. Requer espaço livre (>= 256 MiB) depois da ISO; grave a ISO com `dd` e deixe o resto do pendrive vazio. Não testado em hardware real.

## Distribuição confiável

- **Versão** embutida: `rea version` (definida por tag, `-X ...analyzer.Version`). Builds estáticos e `-trimpath`.
- **Release** (`git tag vX.Y.Z && git push --tags`): workflow `release.yml` testa, compila linux/windows/darwin, gera `SHA256SUMS`, SBOM CycloneDX, proveniência de build do GitHub e, se o segredo `REA_SIGNING_KEY` existir, assina `SHA256SUMS` com ed25519.
- **Assinatura própria** (sem dependências):

```bash
rea keygen minha-chave                 # gera minha-chave.pub / minha-chave.sec (nunca sobrescreve)
rea sign minha-chave.sec SHA256SUMS    # cria SHA256SUMS.sig
rea verify minha-chave.pub SHA256SUMS  # OK ou ASSINATURA INVÁLIDA
sha256sum -c SHA256SUMS                # confere os binários/ISO
rea sbom                               # lista de componentes do binário
```

Confira a impressão digital da chave pública por um canal separado antes de confiar nela. A chave secreta fica offline; o projeto ainda não publicou uma chave oficial.

## Atualização offline assinada (`rea update`)

Para atualizar regras YARA (e arquivos em `bin/`, `docs/`) sem internet:

```bash
# No computador do mantenedor (pasta com rules/*.yar):
rea update make -version 7 -name regras-2026-12 -notes "novas regras" -o regras.reapkg ./pacote
rea sign minha-chave.sec regras.reapkg          # gera regras.reapkg.sig

# No laboratório (chave pública confiável em /etc/rea/update.pub):
sudo rea update apply -dry-run regras.reapkg    # só verifica
sudo rea update apply regras.reapkg             # instala em /var/lib/rea/updates
rea update status
```

Garantias: assinatura ed25519 obrigatória (sem chave confiável, nada é instalado); versão tem de ser maior que a instalada (recusa downgrade/replay); hash de cada arquivo conferido; só as pastas `rules/`, `bin/`, `docs/` são aceitas (sem `..`, links ou caminhos absolutos); regras `.yar` são validadas antes de instalar; instalação em área temporária e depois `rename`. Nada do pacote é executado. As regras instaladas entram automaticamente via `REA_RULES_DIR`. Binários em `bin/` ficam em `/var/lib/rea/updates/bin` e não substituem `/usr/local/bin/rea` sozinhos. A ISO não traz chave oficial: coloque a sua em `/etc/rea/update.pub`.

## Relatórios em PDF, HTML e Markdown

```bash
rea analyze -format pdf  -o relatorio.pdf  amostra.bin
rea analyze -format html -o relatorio.html amostra.bin
rea analyze -format md   -lang en amostra.bin
```

Os três formatos são gerados do mesmo modelo de blocos (`internal/report/blocks.go`), então o conteúdo é idêntico. O HTML é autônomo, sem scripts nem recursos externos, tudo escapado e com CSP `default-src 'none'`. O PDF é gerado sem dependências (A4, fontes base-14, texto monoespaçado, sem JavaScript/ações/anexos); caracteres fora do Latin-1 aparecem como `?`. Na interface gráfica, escolha o formato ao lado de "Exportar relatório". Os achados (`findings`) vêm do analisador em inglês e não são traduzidos.

## Interface em inglês

A interface gráfica abre no idioma do navegador (pt ou en) e tem um seletor de idioma no topo (a escolha fica no navegador). Também são bilíngues: relatórios (`rea analyze -lang en`), avisos (`rea notices -lang en`) e o idioma das respostas do chat. Os textos em português são a fonte (`internal/gui/web/i18n.js` traz o dicionário inglês). Ainda em português: mensagens de erro da CLI, ajuda (`usage`) e os achados do analisador, que são gerados em inglês.

## Interface: camadas e acessibilidade

A GUI separa tokens/estilo (`css/`), apresentação (`views.js`), comportamento (`actions.js`) e um mapa declarativo de componentes e eventos (`map.js`), sem frameworks e com a CSP intacta. Detalhes, componentes, estados e como integrar um editor visual (ex.: Penpot) em [`docs/UI.md`](docs/UI.md).
