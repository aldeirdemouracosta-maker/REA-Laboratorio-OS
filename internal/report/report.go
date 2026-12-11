// Package report defines the analysis report and its renderers.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/archive"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/binfmt"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/filetype"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/firmware"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/hashing"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/rules"
)

type FileInfo struct {
	Path    string `json:"path"`
	Name    string `json:"name"`
	Size    int64  `json:"size"`
	Mode    string `json:"mode"`
	ModTime string `json:"mod_time"`
}

type Finding struct {
	Severity string `json:"severity"`
	Message  string `json:"message"`
}

type Report struct {
	Tool              string          `json:"tool"`
	Version           string          `json:"version"`
	GeneratedAt       string          `json:"generated_at"`
	File              FileInfo        `json:"file"`
	Hashes            hashing.Digests `json:"hashes"`
	Type              filetype.Info   `json:"type"`
	Entropy           float64         `json:"entropy"`
	Binary            *binfmt.Info    `json:"binary,omitempty"`
	Archive           *archive.Info   `json:"archive,omitempty"`
	Firmware          *firmware.Info  `json:"firmware,omitempty"`
	Rules             []rules.Match   `json:"rules,omitempty"`
	Findings          []Finding       `json:"findings"`
	Strings           []string        `json:"strings,omitempty"`
	StringsTotal      int             `json:"strings_total"`
	ReadOnly          bool            `json:"read_only"`
	IntegrityVerified bool            `json:"integrity_verified"`
}

// WriteJSON renders the report as indented JSON.
func (r *Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// WriteMarkdown renders a human-readable evidence report.
func (r *Report) WriteMarkdown(w io.Writer) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# Relatório REA — %s\n\n", r.File.Name)
	fmt.Fprintf(&b, "Gerado por %s %s em %s\n\n", r.Tool, r.Version, r.GeneratedAt)
	b.WriteString("## Arquivo\n\n")
	fmt.Fprintf(&b, "- Caminho: `%s`\n- Tamanho: %d bytes\n- Modificado em: %s\n- Tipo: %s (`%s`, categoria %s)\n- Entropia: %.3f bits/byte\n\n",
		r.File.Path, r.File.Size, r.File.ModTime, r.Type.Name, r.Type.MIME, r.Type.Kind, r.Entropy)
	b.WriteString("## Hashes\n\n| Algoritmo | Valor |\n|---|---|\n")
	fmt.Fprintf(&b, "| MD5 | `%s` |\n| SHA-1 | `%s` |\n| SHA-256 | `%s` |\n\n", r.Hashes.MD5, r.Hashes.SHA1, r.Hashes.SHA256)
	if bi := r.Binary; bi != nil {
		fmt.Fprintf(&b, "## Estrutura binária\n\n- Formato: %s %d-bit, %s, %s\n- Entry point: 0x%x\n- Símbolos: %d (stripped: %v)\n- Bibliotecas: %s\n- Imports: %d\n\n", bi.Format, bi.Bits, bi.Arch, bi.Kind, bi.Entry, bi.Symbols, bi.Stripped, strings.Join(bi.Libraries, ", "), len(bi.Imports))
		b.WriteString("| Seção | Endereço | Tamanho | Flags |\n|---|---|---|---|\n")
		for _, s := range bi.Sections {
			fmt.Fprintf(&b, "| `%s` | 0x%x | %d | %s |\n", s.Name, s.Addr, s.Size, s.Flags)
		}
		b.WriteString("\n")
	}
	if ar := r.Archive; ar != nil {
		fmt.Fprintf(&b, "## Contêiner ZIP (%s)\n\n- Entradas: %d\n- Tamanho descompactado: %d bytes (compactado: %d)\n", ar.Flavor, ar.EntryCount, ar.TotalSize, ar.TotalCompressed)
		if a := ar.APK; a != nil {
			fmt.Fprintf(&b, "- Pacote: %s\n- DEX: %s\n- ABIs nativas: %s (%d libs)\n- Assinaturas: %s\n- Permissões (%d):\n", a.Package, strings.Join(a.DexFiles, ", "), strings.Join(a.NativeABIs, ", "), a.NativeLibs, strings.Join(a.Signatures, ", "), len(a.Permissions))
			for _, p := range a.Permissions {
				fmt.Fprintf(&b, "  - `%s`\n", p)
			}
		}
		b.WriteString("\n| Entrada | Tamanho | Método | SHA-256 |\n|---|---|---|---|\n")
		for _, e := range ar.Entries {
			fmt.Fprintf(&b, "| `%s` | %d | %s | `%s` |\n", e.Name, e.Size, e.Method, e.SHA256)
		}
		b.WriteString("\n")
	}
	if fw := r.Firmware; fw != nil {
		b.WriteString("## Firmware / imagem de disco\n\n")
		if iso := fw.ISO; iso != nil {
			fmt.Fprintf(&b, "- ISO 9660: volume `%s`, sistema `%s`, criada em %s, aplicação `%s`\n- Tamanho declarado: %d bytes (Joliet: %v)\n", iso.VolumeID, iso.SystemID, iso.Created, iso.Application, iso.DeclaredLen, iso.Joliet)
			for _, e := range iso.Boot {
				fmt.Fprintf(&b, "- El Torito: %s, bootável=%v, mídia=%s, RBA=%d\n", e.Platform, e.Bootable, e.Media, e.LoadRBA)
			}
		}
		for _, p := range fw.Partitions {
			fmt.Fprintf(&b, "- Partição %s #%d tipo %s `%s` LBA %d, %d setores\n", p.Scheme, p.Index, p.Type, p.Name, p.StartLBA, p.Sectors)
		}
		if len(fw.HighEntropy) > 0 {
			b.WriteString("\nRegiões de alta entropia:\n\n")
			for _, g := range fw.HighEntropy {
				fmt.Fprintf(&b, "- 0x%x–0x%x (%.2f bits/byte)\n", g.Start, g.End, g.Entropy)
			}
		}
		b.WriteString("\n| Offset | Assinatura |\n|---|---|\n")
		for _, h := range fw.Hits {
			fmt.Fprintf(&b, "| 0x%x | %s |\n", h.Offset, h.Name)
		}
		b.WriteString("\n")
	}
	if len(r.Rules) > 0 {
		b.WriteString("## Regras que casaram\n\n| Regra | Severidade | Descrição | Offsets |\n|---|---|---|---|\n")
		for _, m := range r.Rules {
			var offs []string
			for id, o := range m.Strings {
				for _, x := range o {
					offs = append(offs, fmt.Sprintf("$%s@0x%x", id, x))
				}
			}
			sort.Strings(offs)
			fmt.Fprintf(&b, "| `%s` | %s | %s | %s |\n", m.Rule, m.Severity, m.Description, strings.Join(offs, " "))
		}
		b.WriteString("\n")
	}
	b.WriteString("## Achados\n\n")
	if len(r.Findings) == 0 {
		b.WriteString("Nenhum achado.\n\n")
	}
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "- **%s**: %s\n", f.Severity, f.Message)
	}
	fmt.Fprintf(&b, "\n## Strings\n\n%d encontradas; mostrando %d.\n\n", r.StringsTotal, len(r.Strings))
	if len(r.Strings) > 0 {
		b.WriteString("```\n" + strings.Join(r.Strings, "\n") + "\n```\n\n")
	}
	b.WriteString("## Integridade\n\n")
	fmt.Fprintf(&b, "- Análise somente leitura: %v\n- Hash reverificado após análise: %v\n", r.ReadOnly, r.IntegrityVerified)
	_, err := io.WriteString(w, b.String())
	return err
}
