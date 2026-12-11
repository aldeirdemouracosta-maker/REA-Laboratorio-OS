package main

import (
	"fmt"
	"io"
	"os"

	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/rules"
)

func rulesCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "list":
		rs, err := rules.Builtin()
		if err != nil {
			fmt.Fprintln(stderr, "erro:", err)
			return 1
		}
		fmt.Fprint(stdout, rs.Describe())
		return 0
	case "check":
		if len(args) < 2 {
			fmt.Fprint(stderr, usage)
			return 2
		}
		rc := 0
		for _, f := range args[1:] {
			b, err := os.ReadFile(f)
			if err != nil {
				fmt.Fprintln(stderr, "erro:", err)
				rc = 1
				continue
			}
			rs, err := rules.Parse(string(b))
			if err != nil {
				fmt.Fprintf(stderr, "%s: %v\n", f, err)
				rc = 1
				continue
			}
			fmt.Fprintf(stdout, "%s: ok (%d regra(s))\n", f, len(rs.Rules))
		}
		return rc
	}
	fmt.Fprint(stderr, usage)
	return 2
}
