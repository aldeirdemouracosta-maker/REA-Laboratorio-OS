package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/netinvest"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/report"
)

func urlCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("url", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fetch := fs.Bool("fetch", false, "baixa a URL para a quarentena e analisa (precisa de rede)")
	q := fs.String("quarantine", "quarantine", "pasta de quarentena (somente com -fetch)")
	insecure := fs.Bool("insecure", false, "aceita certificado TLS inválido (ainda é registrado)")
	priv := fs.Bool("allow-private", false, "permite endereços privados/loopback (só para redes de laboratório)")
	maxMB := fs.Int("max-mb", 64, "limite de download em MB")
	format := fs.String("format", "text", "text ou json")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var out any
	if *fetch {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		res, err := netinvest.Fetch(ctx, fs.Arg(0), netinvest.Options{QuarantineDir: *q, AllowPrivate: *priv, Insecure: *insecure,
			MaxBytes: int64(*maxMB) << 20, Timeout: 60 * time.Second})
		if err != nil {
			fmt.Fprintln(stderr, "erro:", err)
			if res != nil && *format == "text" {
				printURL(stderr, res.URL.Defanged, res.Findings)
			}
			return 1
		}
		out = res
		if *format == "text" {
			fmt.Fprintf(stdout, "URL: %s\nFinal: %s (HTTP %d, %s)\n", res.URL.Defanged, res.FinalURL, res.Status, res.ContentType)
			for i, h := range res.Chain {
				fmt.Fprintf(stdout, "  salto %d: %s -> %d %s\n", i, h.URL, h.Status, h.Location)
			}
			if res.TLS != nil {
				fmt.Fprintf(stdout, "TLS: %s | emissor %s | %d dias restantes | %s\n", res.TLS.Subject, res.TLS.Issuer, res.TLS.DaysLeft, res.TLS.Version)
			}
			fmt.Fprintf(stdout, "Quarentena: %s (%d bytes, sha256 %s)\n", res.File, res.Size, res.SHA256)
			if res.Report != nil {
				fmt.Fprintf(stdout, "Tipo real: %s (%s), entropia %.2f\n", res.Report.Type.Name, res.Report.Type.Kind, res.Report.Entropy)
			}
			if res.HTML != nil {
				fmt.Fprintf(stdout, "HTML: título %q, %d formulário(s), %d com senha, %d script(s), %d iframe(s)\n", res.HTML.Title, res.HTML.Forms, res.HTML.PasswordForms, res.HTML.Scripts, res.HTML.Iframes)
			}
			printURL(stdout, "", res.Findings)
			fmt.Fprintf(stdout, "\nPróximo passo: rea analyze %s\n", res.File)
			return 0
		}
	} else {
		info, err := netinvest.CheckURL(fs.Arg(0))
		if err != nil {
			fmt.Fprintln(stderr, "erro:", err)
			return 1
		}
		out = info
		if *format == "text" {
			fmt.Fprintf(stdout, "URL (inofensiva): %s\nHost: %s\n", info.Defanged, info.Host)
			printURL(stdout, "", info.Findings)
			fmt.Fprintln(stdout, "\n(análise offline; use -fetch para baixar e analisar o conteúdo)")
			return 0
		}
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
	return 0
}

func printURL(w io.Writer, head string, fs []report.Finding) {
	if head != "" {
		fmt.Fprintln(w, head)
	}
	if len(fs) == 0 {
		fmt.Fprintln(w, "Achados: nenhum")
		return
	}
	fmt.Fprintln(w, "Achados:")
	for _, f := range fs {
		fmt.Fprintf(w, "  [%s] %s\n", strings.ToUpper(f.Severity), f.Message)
	}
}
