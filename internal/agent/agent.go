// Package agent runs the REA Chat conversation with tool use. It is shared by
// the CLI chat and the GUI so both obey the same guarded tools.
package agent

import (
	"context"
	"fmt"
	"strings"

	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/llm"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/mcp"
	"github.com/aldeirdemouracosta-maker/rea-laboratorio-os/internal/report"
)

const (
	MaxSteps     = 6
	maxToolBytes = 12000
)

// Heavy tools need explicit approval before running.
var Heavy = map[string]bool{"rea_ghidra": true, "rea_url_fetch": true, "rea_extract": true}

// Event is emitted while a turn runs.
type Event struct {
	Type string // delta, tool, notice
	Text string
	Name string // tool name
	Args string
}

// Session is one conversation.
type Session struct {
	Client  *llm.Client
	Tools   *mcp.Server // nil disables tools
	Msgs    []llm.Message
	Confirm func(tool string) bool // nil denies heavy tools
}

// New creates a session with the system prompt (and tool list, if any).
func New(c *llm.Client, tools *mcp.Server) *Session {
	sys := llm.SystemPrompt
	if tools != nil {
		var infos []llm.ToolInfo
		for _, t := range tools.Tools() {
			infos = append(infos, llm.ToolInfo{Name: t.Name, Description: t.Description, Schema: t.Schema})
		}
		sys += llm.ToolPrompt(infos)
	}
	return &Session{Client: c, Tools: tools, Msgs: []llm.Message{{Role: "system", Content: sys}}}
}

// SetLanguage tells the model which language to answer in ("pt" or "en").
func (s *Session) SetLanguage(lang string) {
	if strings.HasPrefix(strings.ToLower(lang), "en") && len(s.Msgs) > 0 && s.Msgs[0].Role == "system" {
		s.Msgs[0].Content += "\n\nAlways answer in English."
	}
}

// AddReport puts an analysis report in the conversation as untrusted data.
func (s *Session) AddReport(rep *report.Report) error {
	rc, err := llm.ReportContext(rep)
	if err != nil {
		return err
	}
	s.Msgs = append(s.Msgs, llm.Message{Role: "user", Content: rc})
	return nil
}

// Ask sends text and runs the tool loop until the model answers without a
// tool call. On error the unanswered user message is rolled back.
func (s *Session) Ask(ctx context.Context, text string, ev func(Event)) error {
	if ev == nil {
		ev = func(Event) {}
	}
	mark := len(s.Msgs)
	s.Msgs = append(s.Msgs, llm.Message{Role: "user", Content: text})
	for step := 0; ; step++ {
		ans, err := s.Client.Chat(ctx, s.Msgs, func(d string) { ev(Event{Type: "delta", Text: d}) })
		if err != nil {
			s.Msgs = s.Msgs[:mark]
			return err
		}
		s.Msgs = append(s.Msgs, llm.Message{Role: "assistant", Content: ans})
		call := llm.ParseToolCall(ans)
		if call == nil || s.Tools == nil {
			return nil
		}
		if step >= MaxSteps {
			ev(Event{Type: "notice", Text: "limite de chamadas de ferramenta atingido"})
			return nil
		}
		var out string
		if Heavy[call.Name] && (s.Confirm == nil || !s.Confirm(call.Name)) {
			out = "erro: o usuário negou a execução desta ferramenta"
		} else {
			ev(Event{Type: "tool", Name: call.Name, Args: string(call.Args)})
			res, err := s.Tools.Call(call.Name, call.Args)
			if err != nil {
				res = "erro: " + err.Error()
			}
			out = res
		}
		if len(out) > maxToolBytes {
			out = out[:maxToolBytes] + "\n...[truncado]"
		}
		s.Msgs = append(s.Msgs, llm.Message{Role: "user", Content: fmt.Sprintf(
			"<resultado_ferramenta nome=%q dados_nao_confiaveis=\"true\">\n%s\n</resultado_ferramenta>",
			strings.TrimSpace(call.Name), out)})
	}
}
