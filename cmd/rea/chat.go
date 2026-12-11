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

	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/agent"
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
	}
	sess := agent.New(c, srv)
	first := ""
	if fs.NArg() > 0 {
		rep, err := analyzer.Analyze(fs.Arg(0), analyzer.DefaultOptions())
		if err != nil {
			fmt.Fprintln(stderr, "erro:", err)
			return 1
		}
		if err := sess.AddReport(rep); err != nil {
			fmt.Fprintln(stderr, "erro:", err)
			return 1
		}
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
	sess.Confirm = func(tool string) bool { return confirm(fmt.Sprintf("Executar %s (lento) nesta amostra?", tool)) }
	ask := func(text string) bool {
		err := sess.Ask(ctx, text, func(e agent.Event) {
			switch e.Type {
			case "delta":
				fmt.Fprint(stdout, e.Text)
			case "tool":
				fmt.Fprintf(stderr, "\n[ferramenta] %s %s\n", e.Name, e.Args)
			case "notice":
				fmt.Fprintln(stderr, e.Text)
			}
		})
		fmt.Fprintln(stdout)
		if err != nil {
			fmt.Fprintln(stderr, "erro:", err)
			return false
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
