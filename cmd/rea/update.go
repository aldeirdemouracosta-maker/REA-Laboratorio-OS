package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/update"
)

const (
	defaultUpdateDest = "/var/lib/rea/updates"
	defaultUpdatePub  = "/etc/rea/update.pub"
)

func updateCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	fail := func(err error) int { fmt.Fprintln(stderr, "erro:", err); return 1 }
	switch args[0] {
	case "make":
		fs := flag.NewFlagSet("update make", flag.ContinueOnError)
		fs.SetOutput(stderr)
		name := fs.String("name", "rea-update", "nome do pacote")
		ver := fs.Int("version", 0, "número de versão (inteiro, sempre crescente)")
		notes := fs.String("notes", "", "notas")
		out := fs.String("o", "rea-update.reapkg", "arquivo de saída")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 1 || *ver <= 0 {
			fmt.Fprint(stderr, usage)
			return 2
		}
		pkg, err := update.Build(fs.Arg(0), *name, *ver, *notes)
		if err != nil {
			return fail(err)
		}
		if err := os.WriteFile(*out, pkg, 0o644); err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "pacote: %s\nAgora assine: rea sign <chave.sec> %s\n", *out, *out)
	case "apply":
		fs := flag.NewFlagSet("update apply", flag.ContinueOnError)
		fs.SetOutput(stderr)
		pub := fs.String("pubkey", defaultUpdatePub, "chave pública confiável")
		dest := fs.String("dest", defaultUpdateDest, "pasta de instalação")
		dry := fs.Bool("dry-run", false, "só verifica, não instala")
		if fs.Parse(args[1:]) != nil || fs.NArg() < 1 || fs.NArg() > 2 {
			fmt.Fprint(stderr, usage)
			return 2
		}
		pkgPath := fs.Arg(0)
		sigPath := pkgPath + ".sig"
		if fs.NArg() == 2 {
			sigPath = fs.Arg(1)
		}
		pkg, err := os.ReadFile(pkgPath)
		if err != nil {
			return fail(err)
		}
		sig, err := os.ReadFile(sigPath)
		if err != nil {
			return fail(err)
		}
		pk, err := os.ReadFile(*pub)
		if err != nil {
			return fail(fmt.Errorf("chave pública confiável não encontrada: %w", err))
		}
		m, err := update.Apply(pkg, string(sig), string(pk), *dest, *dry)
		if err != nil {
			return fail(err)
		}
		verb := "instalada"
		if *dry {
			verb = "verificada (dry-run, nada instalado)"
		}
		fmt.Fprintf(stdout, "atualização %q versão %d %s em %s (%d arquivos)\n", m.Name, m.Version, verb, *dest, len(m.Files))
		for _, f := range m.Files {
			fmt.Fprintf(stdout, "  %s  %s\n", f.SHA256[:12], f.Path)
		}
	case "status":
		fs := flag.NewFlagSet("update status", flag.ContinueOnError)
		dest := fs.String("dest", defaultUpdateDest, "pasta de instalação")
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		fmt.Fprintf(stdout, "versão de atualização instalada: %d (%s)\n", update.Installed(*dest), *dest)
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}
	return 0
}
