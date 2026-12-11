package report

import (
	"encoding/json"
	"html"
	"io"
	"strings"
)

// WriteJSON renders the report as indented JSON.
func (r *Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// WriteMarkdown renders a Portuguese Markdown report.
func (r *Report) WriteMarkdown(w io.Writer) error { return r.WriteMarkdownLang(w, "pt") }

func mdCell(s string) string {
	return strings.NewReplacer("|", "\\|", "\n", " ").Replace(s)
}

func (r *Report) WriteMarkdownLang(w io.Writer, l string) error {
	var b strings.Builder
	for _, k := range r.Blocks(l) {
		switch k.Kind {
		case "h1":
			b.WriteString("# " + k.Text + "\n\n")
		case "h2":
			b.WriteString("## " + k.Text + "\n\n")
		case "p":
			b.WriteString(k.Text + "\n\n")
		case "list":
			for _, it := range k.Items {
				b.WriteString("- " + it + "\n")
			}
			b.WriteString("\n")
		case "table":
			if len(k.Rows) == 0 {
				continue
			}
			b.WriteString("| " + strings.Join(k.Head, " | ") + " |\n|" + strings.Repeat("---|", len(k.Head)) + "\n")
			for _, row := range k.Rows {
				cells := make([]string, len(row))
				for i, c := range row {
					cells[i] = mdCell(c)
				}
				b.WriteString("| " + strings.Join(cells, " | ") + " |\n")
			}
			b.WriteString("\n")
		case "code":
			b.WriteString("```\n" + k.Text + "\n```\n\n")
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

const htmlCSS = `body{font:15px/1.5 system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;color:#1b1b1f}
h1{border-bottom:3px solid #b8860b}h2{margin-top:2rem;border-bottom:1px solid #ccc}
table{border-collapse:collapse;width:100%;font-size:13px}td,th{border:1px solid #ccc;padding:.25rem .5rem;text-align:left;vertical-align:top;word-break:break-all}
th{background:#f2efe6}pre{background:#f6f6f6;padding:.75rem;overflow:auto;white-space:pre-wrap;word-break:break-all}
code,td{font-family:ui-monospace,monospace}li{margin:.15rem 0}`

// WriteHTML renders a self-contained, script-free HTML report. Every value
// (file names, strings from the sample) is escaped; a CSP forbids scripts and
// any external resource.
func (r *Report) WriteHTML(w io.Writer, l string) error {
	var b strings.Builder
	e := html.EscapeString
	code := "pt-BR"
	if lang(l) == 1 {
		code = "en"
	}
	b.WriteString(`<!DOCTYPE html><html lang="` + code + `"><head><meta charset="utf-8">` +
		`<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">` +
		`<meta name="viewport" content="width=device-width,initial-scale=1"><title>` + e(r.File.Name) + `</title><style>` + htmlCSS + `</style></head><body>`)
	for _, k := range r.Blocks(l) {
		switch k.Kind {
		case "h1":
			b.WriteString("<h1>" + e(k.Text) + "</h1>")
		case "h2":
			b.WriteString("<h2>" + e(k.Text) + "</h2>")
		case "p":
			b.WriteString("<p>" + e(k.Text) + "</p>")
		case "list":
			b.WriteString("<ul>")
			for _, it := range k.Items {
				b.WriteString("<li>" + e(it) + "</li>")
			}
			b.WriteString("</ul>")
		case "table":
			if len(k.Rows) == 0 {
				continue
			}
			b.WriteString("<table><thead><tr>")
			for _, h := range k.Head {
				b.WriteString("<th>" + e(h) + "</th>")
			}
			b.WriteString("</tr></thead><tbody>")
			for _, row := range k.Rows {
				b.WriteString("<tr>")
				for _, c := range row {
					b.WriteString("<td>" + e(c) + "</td>")
				}
				b.WriteString("</tr>")
			}
			b.WriteString("</tbody></table>")
		case "code":
			b.WriteString("<pre>" + e(k.Text) + "</pre>")
		}
	}
	b.WriteString("</body></html>\n")
	_, err := io.WriteString(w, b.String())
	return err
}
