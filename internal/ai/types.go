package ai

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

const MaxPromptBytes = 24 * 1024

var (
	ErrNoProvider      = errors.New("AI unavailable: configure a provider in Settings")
	ErrExternalBlocked = errors.New("external provider disabled: enable external providers and approve data sharing in Settings")
	ErrSecretSurvived  = errors.New("AI call aborted: secret pattern remained after redaction")
)

type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type Request struct {
	Task        string    `json:"task,omitempty"`
	Provider    string    `json:"provider,omitempty"`
	Model       string    `json:"model,omitempty"`
	System      string    `json:"system,omitempty"`
	Messages    []Message `json:"messages,omitempty"`
	Prompt      string    `json:"prompt,omitempty"`
	MaxTokens   int       `json:"max_tokens,omitempty"`
	Temperature float64   `json:"temperature,omitempty"`
	UserID      string    `json:"user_id,omitempty"`
	ScanID      string    `json:"scan_id,omitempty"`
}

type Response struct {
	Content          string  `json:"content"`
	Model            string  `json:"model,omitempty"`
	Provider         string  `json:"provider,omitempty"`
	PromptTokens     int     `json:"prompt_tokens"`
	CompletionTokens int     `json:"completion_tokens"`
	TotalTokens      int     `json:"total_tokens"`
	CostUSD          float64 `json:"cost_usd"`
	Redactions       int     `json:"redactions"`
	External         bool    `json:"external"`
}

// Provider is implemented by Ollama, local OpenAI-compatible servers, and
// gated external providers.
type Provider interface {
	Name() string
	Kind() string
	DefaultModel() string
	FastModel() string
	Complete(ctx context.Context, req Request) (Response, error)
	Stream(ctx context.Context, req Request, out chan<- string) error
	Models(ctx context.Context) ([]string, error)
	Ping(ctx context.Context) error
}

// NormalizeMessages turns System/Prompt/Messages into a chat message slice.
func NormalizeMessages(req Request) []Message {
	msgs := make([]Message, 0, len(req.Messages)+2)
	if strings.TrimSpace(req.System) != "" {
		msgs = append(msgs, Message{Role: "system", Content: req.System})
	}
	for _, m := range req.Messages {
		role := strings.ToLower(strings.TrimSpace(m.Role))
		if role == "" {
			role = "user"
		}
		msgs = append(msgs, Message{Role: role, Content: m.Content})
	}
	if strings.TrimSpace(req.Prompt) != "" {
		msgs = append(msgs, Message{Role: "user", Content: req.Prompt})
	}
	return msgs
}

func joinMessagesForScan(system string, msgs []Message) string {
	var b strings.Builder
	b.WriteString(system)
	for _, m := range msgs {
		b.WriteString("\n")
		b.WriteString(m.Role)
		b.WriteString(": ")
		b.WriteString(m.Content)
	}
	return b.String()
}

func estimateTokens(s string) int {
	n := len([]byte(s))
	if n == 0 {
		return 0
	}
	return (n + 3) / 4
}

func errorSnippet(body []byte) string {
	s := strings.TrimSpace(string(body))
	if len(s) > 300 {
		s = s[:300]
	}
	red, _ := Redact(s)
	return red
}

func unavailable(format string, args ...any) error {
	msg := fmt.Sprintf(format, args...)
	if !strings.HasPrefix(strings.ToLower(msg), "ai unavailable") {
		msg = "AI unavailable: " + msg
	}
	return errors.New(msg)
}
