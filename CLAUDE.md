# REA-Laboratório OS

Laboratório portátil de engenharia reversa. Núcleo em Go (somente stdlib).

- Build/teste: `go build ./cmd/rea`, `go vet ./... && go test ./...`
- Pacotes: `internal/{hashing,filetype,entropy,binfmt,archive,firmware,rules,extract,netinvest,ghidra,mcp,llm,agent,gui,notices,analyzer,report}`, CLI em `cmd/rea`.
- Regra de ouro: **amostras são somente leitura e nunca são executadas**. Ver `plugin/rea-lab/skills/rea-safety`.
- `samples/` e `reports/` não são versionados.
- Agentes, skills e comandos ficam no plugin `plugin/rea-lab` (marketplace em `.claude-plugin/`). O servidor MCP é `rea mcp` (`.mcp.json`); instale o binário no PATH com `go install ./cmd/rea`.
- GUI: camadas em `internal/gui/web` (ver `docs/UI.md`). Sem inline script/style, sem innerHTML, sem dependências; `map.js` liga componentes a ações e é validado por teste.
