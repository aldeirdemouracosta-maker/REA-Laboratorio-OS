package main

import (
	"fmt"
	"io"
	"os"
	"runtime/debug"

	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/analyzer"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/trust"
)

// keygen <prefixo> | sign <chave.sec> <arquivo> | verify <chave.pub> <arquivo> [sig] | sbom
func trustCmd(cmd string, args []string, stdout, stderr io.Writer) int {
	fail := func(err error) int { fmt.Fprintln(stderr, "erro:", err); return 1 }
	switch cmd {
	case "keygen":
		if len(args) != 1 {
			fmt.Fprint(stderr, usage)
			return 2
		}
		pub, sec, err := trust.GenerateKey()
		if err != nil {
			return fail(err)
		}
		for _, f := range []string{args[0] + ".pub", args[0] + ".sec"} {
			if _, err := os.Lstat(f); err == nil {
				return fail(fmt.Errorf("%s já existe; não sobrescrevo chaves", f))
			}
		}
		if err := os.WriteFile(args[0]+".sec", []byte(sec), 0o600); err != nil {
			return fail(err)
		}
		if err := os.WriteFile(args[0]+".pub", []byte(pub), 0o644); err != nil {
			return fail(err)
		}
		fp, _ := trust.Fingerprint(pub)
		fmt.Fprintf(stdout, "Chave pública: %s.pub\nChave secreta: %s.sec (guarde offline, nunca publique)\nImpressão digital: %s\n", args[0], args[0], fp)
	case "sign":
		if len(args) != 2 {
			fmt.Fprint(stderr, usage)
			return 2
		}
		sig, err := trust.SignFile(args[0], args[1])
		if err != nil {
			return fail(err)
		}
		if err := os.WriteFile(args[1]+".sig", []byte(sig), 0o644); err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "assinatura: %s.sig\n", args[1])
	case "verify":
		if len(args) < 2 || len(args) > 3 {
			fmt.Fprint(stderr, usage)
			return 2
		}
		sigPath := args[1] + ".sig"
		if len(args) == 3 {
			sigPath = args[2]
		}
		if err := trust.VerifyFile(args[0], args[1], sigPath); err != nil {
			return fail(err)
		}
		fmt.Fprintln(stdout, "OK: assinatura válida")
	case "sbom":
		bi, _ := debug.ReadBuildInfo()
		b, err := trust.SBOM("rea", analyzer.Version, bi)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintln(stdout, string(b))
	}
	return 0
}
