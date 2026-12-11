// Package notices builds the first-run / "what is missing" notifications
// shown after installing the ISO. They are computed from the live system, so
// each one disappears by itself once the problem is solved.
package notices

import (
	"context"
	"os"
	"strings"

	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/ghidra"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/llm"
)

// Notice is one notification.
type Notice struct {
	ID       string   `json:"id"`
	Severity string   `json:"severity"` // info, warn
	Title    string   `json:"title"`
	Body     string   `json:"body"`
	Commands []string `json:"commands,omitempty"`
}

// Backend is a detected LLM server.
type Backend struct {
	Kind   string
	Models []string
}

// State is the observed system state (injectable for tests).
type State struct {
	Backends       []Backend
	GhidraFound    bool
	OnLive         bool // running from the Live USB
	HasPersistence bool
	HasReaNet      bool
	SampleCount    int
}

// Gather probes the real system.
func Gather(ctx context.Context, samplesDirs []string) State {
	var st State
	for _, c := range llm.Detect(ctx) {
		ms, _ := c.Models(ctx)
		st.Backends = append(st.Backends, Backend{Kind: c.Kind, Models: ms})
	}
	_, err := ghidra.New()
	st.GhidraFound = err == nil
	st.OnLive = exists("/run/live/medium")
	st.HasPersistence = exists("/run/live/persistence")
	st.HasReaNet = exists("/usr/local/sbin/rea-net")
	for _, d := range samplesDirs {
		if es, err := os.ReadDir(d); err == nil {
			st.SampleCount += len(es)
		}
	}
	return st
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// Build turns a State into notifications (pure function).
func Build(st State) []Notice {
	var out []Notice
	add := func(n Notice) { out = append(out, n) }

	anyModel := false
	for _, b := range st.Backends {
		if len(b.Models) > 0 {
			anyModel = true
		}
	}
	switch {
	case len(st.Backends) == 0:
		n := Notice{ID: "llm-none", Severity: "warn", Title: "Modelos de IA não estão na ISO",
			Body: "O REA Chat precisa de um servidor de IA local (Ollama, llama.cpp ou LM Studio) e de um modelo. Eles não vêm na ISO por causa do tamanho e das licenças. Instale um deles, baixe um modelo e volte aqui: este aviso some sozinho."}
		if st.HasReaNet {
			n.Body += " A rede está bloqueada por padrão; libere só para o download e bloqueie de novo."
			n.Commands = []string{"rea-net on", "# instale o servidor e baixe o modelo", "rea-net off"}
		}
		add(n)
	case !anyModel:
		add(Notice{ID: "llm-no-models", Severity: "warn", Title: "Servidor de IA encontrado, mas sem modelo",
			Body:     "Há um servidor de IA local rodando, porém nenhum modelo carregado. Baixe ou carregue um modelo para usar o Chat REA.",
			Commands: []string{"ollama pull <modelo>   # Ollama", "# LM Studio / llama.cpp: carregue um arquivo .gguf"}})
	}
	if !st.GhidraFound {
		add(Notice{ID: "ghidra-missing", Severity: "info", Title: "Ghidra não instalado",
			Body:     "A análise profunda de executáveis (funções, decompilação) usa o Ghidra. Ele só entra na ISO se for informado no build com hash conferido, ou pode ser instalado depois e apontado por GHIDRA_HOME.",
			Commands: []string{"export GHIDRA_HOME=/caminho/do/ghidra"}})
	}
	if st.OnLive && !st.HasPersistence {
		add(Notice{ID: "no-persistence", Severity: "warn", Title: "Nada é salvo ao desligar",
			Body: "Esta sessão não tem persistência: relatórios e amostras enviadas somem ao reiniciar. Exporte os relatórios para outro dispositivo antes de desligar, ou crie persistência opcional no pendrive com: sudo rea-persist (depois reinicie com o parâmetro de boot persistence)."})
	}
	if st.HasReaNet {
		add(Notice{ID: "net-blocked", Severity: "info", Title: "Rede bloqueada por padrão",
			Body:     "Por segurança, o laboratório não tem saída de rede. Libere apenas quando precisar e nunca com uma amostra ativa em execução.",
			Commands: []string{"rea-net status", "rea-net on", "rea-net off"}})
	}
	if st.SampleCount == 0 {
		add(Notice{ID: "no-samples", Severity: "info", Title: "Nenhuma amostra ainda",
			Body: "Arraste um arquivo para a interface ou copie para a pasta de amostras. O original nunca é modificado."})
	}
	return out
}

// Format renders notices for the terminal.
func Format(ns []Notice) string {
	if len(ns) == 0 {
		return "Nenhum aviso: tudo em ordem.\n"
	}
	var b strings.Builder
	for _, n := range ns {
		b.WriteString("[" + strings.ToUpper(n.Severity) + "] " + n.Title + "\n  " + n.Body + "\n")
		for _, c := range n.Commands {
			b.WriteString("    $ " + c + "\n")
		}
		b.WriteString("\n")
	}
	return b.String()
}
