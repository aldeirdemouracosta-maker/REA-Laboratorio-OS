// Command rea is the REA Core command-line interface.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"context"
	"strings"

	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/analyzer"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/ghidra"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/hashing"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/mcp"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/notices"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/rules"
)

const usage = `REA Core — Reverse Engineering Laboratory (somente leitura)

Uso:
  rea analyze [-format json|md|html|pdf] [-lang pt|en] [-o arquivo] [-min-string N] [-max-strings N] <arquivo>
  rea hash <arquivo>
  rea extract [-o dir] [-offset N] [-format auto|zip|tar|squashfs] <arquivo>   (extração isolada e segura)
  rea rules list|check <arquivo.yar>...   (regras YARA: lista as embutidas / valida regras suas)
  rea ghidra <arquivo>        (requer GHIDRA_HOME; saída JSON)
  rea llm [detect|models] [-backend ollama|llamacpp|lmstudio] [-url URL]
  rea chat [-backend auto|ollama|llamacpp|lmstudio] [-model M] [-url URL] [-allow-remote] [arquivo]
  rea gui [-root dir]... [-addr 127.0.0.1:0] [-no-open]   (interface gráfica local)
  rea notices [-lang pt|en] [-root dir]      (avisos do sistema: IA, Ghidra, rede, persistência)
  rea url [-fetch] [-quarantine dir] [-insecure] [-allow-private] [-format json|text] <url>
  rea mcp [-root dir]...      (servidor MCP via stdio; -root restringe os caminhos)
  rea keygen <prefixo> | sign <chave.sec> <arquivo> | verify <chave.pub> <arquivo> [arquivo.sig]   (ed25519)
  rea update make -version N [-name n] <pasta> | apply [-pubkey k] [-dest d] [-dry-run] <pacote> [pacote.sig] | status
  rea sbom                    (CycloneDX do binário)
  rea version
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "keygen", "sign", "verify", "sbom":
		return trustCmd(args[0], args[1:], stdout, stderr)
	case "update":
		return updateCmd(args[1:], stdout, stderr)
	case "version":
		fmt.Fprintln(stdout, "rea", analyzer.Version)
		return 0
	case "hash":
		if len(args) != 2 {
			fmt.Fprint(stderr, usage)
			return 2
		}
		f, err := os.Open(args[1])
		if err != nil {
			fmt.Fprintln(stderr, "erro:", err)
			return 1
		}
		defer f.Close()
		d, _, err := hashing.Compute(f)
		if err != nil {
			fmt.Fprintln(stderr, "erro:", err)
			return 1
		}
		fmt.Fprintf(stdout, "md5    %s\nsha1   %s\nsha256 %s\n", d.MD5, d.SHA1, d.SHA256)
		return 0
	case "llm":
		return llmCmd(args[1:], stdout, stderr)
	case "chat":
		return chatCmd(args[1:], os.Stdin, stdout, stderr)
	case "ghidra":
		if len(args) != 2 {
			fmt.Fprint(stderr, usage)
			return 2
		}
		c, err := ghidra.New()
		if err != nil {
			fmt.Fprintln(stderr, "erro:", err)
			return 1
		}
		res, log, err := c.Analyze(context.Background(), args[1])
		if err != nil {
			fmt.Fprintln(stderr, "erro:", err)
			fmt.Fprintln(stderr, log)
			return 1
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return 0
	case "extract":
		return extractCmd(args[1:], stdout, stderr)
	case "rules":
		return rulesCmd(args[1:], stdout, stderr)
	case "url":
		return urlCmd(args[1:], stdout, stderr)
	case "notices":
		fs := flag.NewFlagSet("notices", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var roots rootList
		fs.Var(&roots, "root", "pasta de amostras")
		nl := fs.String("lang", "pt", "idioma: pt ou en")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if len(roots) == 0 {
			roots = rootList{"samples"}
		}
		fmt.Fprint(stdout, notices.Format(notices.BuildLang(notices.Gather(context.Background(), roots), *nl)))
		return 0
	case "gui":
		return guiCmd(args[1:], stdout, stderr)
	case "mcp":
		fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var roots rootList
		fs.Var(&roots, "root", "diretório permitido (repetível)")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		// stdout carries only protocol messages; logs go to stderr.
		if err := mcp.NewREAServer(roots).Serve(os.Stdin, stdout); err != nil {
			fmt.Fprintln(stderr, "erro:", err)
			return 1
		}
		return 0
	case "analyze":
		return analyze(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "comando desconhecido: %s\n\n%s", args[0], usage)
	return 2
}

func analyze(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("analyze", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "md", "formato do relatório: json, md, html ou pdf")
	lang := fs.String("lang", "pt", "idioma do relatório: pt ou en")
	out := fs.String("o", "", "arquivo de saída (padrão: stdout)")
	def := analyzer.DefaultOptions()
	var ruleDirs rootList
	fs.Var(&ruleDirs, "rules", "pasta com regras .yar extras (repetível; também $REA_RULES_DIR)")
	minStr := fs.Int("min-string", def.MinString, "tamanho mínimo das strings")
	maxStr := fs.Int("max-strings", def.MaxStrings, "máximo de strings no relatório")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 || (*format != "json" && *format != "md" && *format != "html" && *format != "pdf") || (*lang != "pt" && *lang != "en") {
		fmt.Fprint(stderr, usage)
		return 2
	}
	opts := analyzer.Options{MinString: *minStr, MaxStrings: *maxStr}
	if len(ruleDirs) > 0 {
		rs, err := rules.Builtin()
		if err != nil {
			fmt.Fprintln(stderr, "erro:", err)
			return 1
		}
		for _, d := range ruleDirs {
			extra, err := rules.LoadDir(d)
			if err != nil {
				fmt.Fprintln(stderr, "erro:", err)
				return 1
			}
			rs.Merge(extra)
		}
		opts.Rules = rs
	}
	rep, err := analyzer.Analyze(fs.Arg(0), opts)
	if err != nil {
		fmt.Fprintln(stderr, "erro:", err)
		return 1
	}
	w := stdout
	if *out != "" {
		// Refuse to overwrite the file under analysis.
		if same(*out, fs.Arg(0)) {
			fmt.Fprintln(stderr, "erro: a saída não pode ser o arquivo original")
			return 1
		}
		f, err := os.Create(*out)
		if err != nil {
			fmt.Fprintln(stderr, "erro:", err)
			return 1
		}
		defer f.Close()
		w = f
	}
	switch *format {
	case "json":
		err = rep.WriteJSON(w)
	case "html":
		err = rep.WriteHTML(w, *lang)
	case "pdf":
		err = rep.WritePDF(w, *lang)
	default:
		err = rep.WriteMarkdownLang(w, *lang)
	}
	if err != nil {
		fmt.Fprintln(stderr, "erro:", err)
		return 1
	}
	return 0
}

func same(a, b string) bool {
	sa, e1 := os.Stat(a)
	sb, e2 := os.Stat(b)
	return e1 == nil && e2 == nil && os.SameFile(sa, sb)
}

type rootList []string

func (r *rootList) String() string     { return strings.Join(*r, ",") }
func (r *rootList) Set(v string) error { *r = append(*r, v); return nil }
