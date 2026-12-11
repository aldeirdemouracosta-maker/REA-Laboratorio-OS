package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"

	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/analyzer"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/llm"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/mcp"
)

type llmFlags struct {
	backend, model, url string
	remote              bool
}

func addLLMFlags(fs *flag.FlagSet, f *llmFlags) {
	fs.StringVar(&f.backend, "backend", "auto", "auto, ollama, llamacpp ou lmstudio")
	fs.StringVar(&f.model, "model", "", "nome do modelo (padrão: primeiro disponível)")
	fs.StringVar(&f.url, "url", "", "URL do servidor (padrão: endereço local do backend)")
	fs.BoolVar(&f.remote, "allow-remote", false, "permite servidor fora desta máquina")
}

func (f llmFlags) client(ctx context.Context) (*llm.Client, error) {
	if f.backend == "auto" {
		found := llm.Detect(ctx)
		if len(found) == 0 {
			return nil, fmt.Errorf("nenhum servidor LLM local encontrado (Ollama :11434, llama.cpp :8080, LM Studio :1234)")
		}
		c := found[0]
		c.Model = f.model
		return c, nil
	}
	return llm.New(f.backend, f.url, f.model, f.remote)
}

func llmCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("llm", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var f llmFlags
	addLLMFlags(fs, &f)
	sub := "detect"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	ctx := context.Background()
	switch sub {
	case "detect":
		found := llm.Detect(ctx)
		if len(found) == 0 {
			fmt.Fprintln(stdout, "nenhum servidor LLM local encontrado")
			return 1
		}
		for _, c := range found {
			ms, _ := c.Models(ctx)
			fmt.Fprintf(stdout, "%-9s %s  modelos: %s\n", c.Kind, c.BaseURL, strings.Join(ms, ", "))
		}
		return 0
	case "models":
		c, err := f.client(ctx)
		if err != nil {
			fmt.Fprintln(stderr, "erro:", err)
			return 1
		}
		ms, err := c.Models(ctx)
		if err != nil {
			fmt.Fprintln(stderr, "erro:", err)
			return 1
		}
		fmt.Fprintln(stdout, strings.Join(ms, "\n"))
		return 0
	}
	fmt.Fprint(stderr, usage)
	return 2
}

func chatCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("chat", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var f llmFlags
	addLLMFlags(fs, &f)
	var roots rootList
	fs.Var(&roots, "root", "diretório que as ferramentas podem ler (repetível; padrão: pasta do arquivo)")
	noTools := fs.Bool("no-tools", false, "desativa as ferramentas (Ghidra, análise)")
	yes := fs.Bool("yes", false, "executa ferramentas pesadas (Ghidra) sem pedir confirmação")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	c, err := f.client(ctx)
	if err != nil {
		fmt.Fprintln(stderr, "erro:", err)
		return 1
	}
	sys := llm.SystemPrompt
	var srv *mcp.Server
	if !*noTools {
		if len(roots) == 0 {
			if fs.NArg() > 0 {
				roots = rootList{filepath.Dir(fs.Arg(0))}
			} else {
				roots = rootList{"."}
			}
		}
		srv = mcp.NewREAServer(roots)
		var infos []llm.ToolInfo
		for _, t := range srv.Tools() {
			infos = append(infos, llm.ToolInfo{Name: t.Name, Description: t.Description, Schema: t.Schema})
		}
		sys += llm.ToolPrompt(infos)
	}
	msgs := []llm.Message{{Role: "system", Content: sys}}
	first := ""
	if fs.NArg() > 0 {
		rep, err := analyzer.Analyze(fs.Arg(0), analyzer.DefaultOptions())
		if err != nil {
			fmt.Fprintln(stderr, "erro:", err)
			return 1
		}
		rc, err := llm.ReportContext(rep)
		if err != nil {
			fmt.Fprintln(stderr, "erro:", err)
			return 1
		}
		msgs = append(msgs, llm.Message{Role: "user", Content: rc})
		first = "Faça a triagem desta amostra: o que é, riscos e próximos passos de análise."
	}
	fmt.Fprintf(stderr, "[REA Chat] %s @ %s — /sair para encerrar\n", c.Kind, c.BaseURL)
	sc := bufio.NewScanner(stdin)
	confirm := func(q string) bool {
		if *yes {
			return true
		}
		fmt.Fprintf(stderr, "%s [s/N] ", q)
		return sc.Scan() && strings.HasPrefix(strings.ToLower(strings.TrimSpace(sc.Text())), "s")
	}
	const maxSteps = 6
	ask := func(text string) bool {
		msgs = append(msgs, llm.Message{Role: "user", Content: text})
		for step := 0; step <= maxSteps; step++ {
			ans, err := c.Chat(ctx, msgs, func(d string) { fmt.Fprint(stdout, d) })
			fmt.Fprintln(stdout)
			if err != nil {
				fmt.Fprintln(stderr, "erro:", err)
				msgs = msgs[:len(msgs)-1]
				return false
			}
			msgs = append(msgs, llm.Message{Role: "assistant", Content: ans})
			call := llm.ParseToolCall(ans)
			if call == nil || srv == nil {
				return true
			}
			if step == maxSteps {
				fmt.Fprintln(stderr, "limite de chamadas de ferramenta atingido")
				return true
			}
			var out string
			if call.Name == "rea_ghidra" && !confirm("Executar rea_ghidra (lento) nesta amostra?") {
				out = "erro: o usuário negou a execução desta ferramenta"
			} else {
				fmt.Fprintf(stderr, "[ferramenta] %s %s\n", call.Name, call.Args)
				res, err := srv.Call(call.Name, call.Args)
				if err != nil {
					res = "erro: " + err.Error()
				}
				out = res
			}
			if len(out) > 12000 {
				out = out[:12000] + "\n...[truncado]"
			}
			msgs = append(msgs, llm.Message{Role: "user", Content: fmt.Sprintf(
				"<resultado_ferramenta nome=%q dados_nao_confiaveis=\"true\">\n%s\n</resultado_ferramenta>", call.Name, out)})
		}
		return true
	}
	if first != "" && !ask(first) {
		return 1
	}
	for ctx.Err() == nil {
		fmt.Fprint(stderr, "> ")
		if !sc.Scan() {
			break
		}
		line := strings.TrimSpace(sc.Text())
		if line == "/sair" || line == "/exit" {
			break
		}
		if line != "" {
			ask(line)
		}
	}
	return 0
}
