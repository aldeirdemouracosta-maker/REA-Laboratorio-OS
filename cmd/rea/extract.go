package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"

	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/extract"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/hashing"
)

func extractCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("extract", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dest := fs.String("o", "", "pasta de destino (padrão: ./extracted/<hash>)")
	off := fs.String("offset", "0", "offset do sistema de arquivos dentro do arquivo (ex.: 0x10000)")
	format := fs.String("format", "auto", "auto, zip, tar ou squashfs")
	maxMB := fs.Int("max-mb", 2048, "limite total extraído, em MB")
	maxFiles := fs.Int("max-files", 20000, "limite de arquivos")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	offset, err := strconv.ParseInt(*off, 0, 64)
	if err != nil {
		fmt.Fprintln(stderr, "erro: offset inválido:", err)
		return 2
	}
	src := fs.Arg(0)
	if *dest == "" {
		f, err := os.Open(src)
		if err != nil {
			fmt.Fprintln(stderr, "erro:", err)
			return 1
		}
		d, _, err := hashing.Compute(f)
		f.Close()
		if err != nil {
			fmt.Fprintln(stderr, "erro:", err)
			return 1
		}
		*dest = filepath.Join("extracted", fmt.Sprintf("%s-%x", d.SHA256[:16], offset))
	}
	res, err := extract.Extract(context.Background(), src, extract.Options{Dest: *dest, Offset: offset, Format: *format,
		MaxTotal: int64(*maxMB) << 20, MaxFiles: *maxFiles})
	if res != nil {
		fmt.Fprintf(stdout, "Formato: %s\nDestino: %s\nArquivos: %d  Pastas: %d  Ignorados: %d  Bytes: %d\n", res.Format, res.Dest, res.Files, res.Dirs, res.Skipped, res.Bytes)
		if res.Truncated != "" {
			fmt.Fprintf(stdout, "ATENÇÃO: extração interrompida: %s\n", res.Truncated)
		}
		for _, w := range res.Warnings {
			fmt.Fprintf(stdout, "  aviso: %s\n", w)
		}
		fmt.Fprintln(stdout, "Os arquivos extraídos são somente leitura e NUNCA devem ser executados. Analise-os com: rea analyze <arquivo>")
	}
	if err != nil {
		fmt.Fprintln(stderr, "erro:", err)
		return 1
	}
	return 0
}
