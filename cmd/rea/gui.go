package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"

	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/gui"
)

func guiCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gui", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var roots rootList
	fs.Var(&roots, "root", "diretório de amostras (repetível; o primeiro recebe os envios; padrão: $REA_SAMPLES_DIR ou ./samples)")
	addr := fs.String("addr", "127.0.0.1:0", "endereço (somente loopback)")
	noOpen := fs.Bool("no-open", false, "não abrir o navegador")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if len(roots) == 0 {
		d := os.Getenv("REA_SAMPLES_DIR")
		if d == "" {
			d = "samples"
		}
		if err := os.MkdirAll(d, 0o755); err != nil {
			fmt.Fprintln(stderr, "erro:", err)
			return 1
		}
		roots = rootList{d}
	}
	srv, err := gui.New(roots)
	if err != nil {
		fmt.Fprintln(stderr, "erro:", err)
		return 1
	}
	ln, url, err := srv.Listen(*addr)
	if err != nil {
		fmt.Fprintln(stderr, "erro:", err)
		return 1
	}
	fmt.Fprintln(stdout, url)
	if !*noOpen {
		if p, err := exec.LookPath("xdg-open"); err == nil {
			_ = exec.Command(p, url).Start()
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := srv.Serve(ctx, ln); err != nil {
		fmt.Fprintln(stderr, "erro:", err)
		return 1
	}
	return 0
}
