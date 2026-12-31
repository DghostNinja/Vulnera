package ai

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"vulnera/internal/config"
)

func defaultHTTP() *http.Client {
	return &http.Client{Timeout: 120 * time.Second}
}

func normalizeBase(base, def string) string {
	base = strings.TrimSpace(base)
	if base == "" {
		return def
	}
	return strings.TrimRight(base, "/")
}

type ollamaProvider struct {
	name      string
	baseURL   string
	model     string
	fastModel string
	client    *http.Client
}

func (p *ollamaProvider) Name() string         { return p.name }
func (p *ollamaProvider) Kind() string         { return "ollama" }
func (p *ollamaProvider) DefaultModel() string { return p.model }
func (p *ollamaProvider) FastModel() string    { return p.fastModel }

type ollamaChatRequest struct {
	Model    string                 `json:"model"`
	Messages []Message              `json:"messages"`
	Stream   bool                   `json:"stream"`
	Options  map[string]interface{} `json:"options,omitempty"`
}

type ollamaChatResponse struct {
	Model           string  `json:"model"`
	Message         Message `json:"message"`
	Done            bool    `json:"done"`
	PromptEvalCount int     `json:"prompt_eval_count"`
	EvalCount       int     `json:"eval_count"`
	Error           string  `json:"error,omitempty"`
}

func (p *ollamaProvider) Complete(ctx context.Context, req Request) (Response, error) {
	model := req.Model
	if model == "" {
		model = p.model
	}
	body, err := json.Marshal(ollamaChatRequest{
		Model: model, Messages: NormalizeMessages(req), Stream: false,
		Options: buildOptions(req),
	})
	if err != nil {
		return Response{}, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL+"/api/chat", bytes.NewReader(body))
	if err != nil {
		return Response{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("User-Agent", "vulnera/1.0")
	resp, err := p.client.Do(httpReq)
	if err != nil {
		return Response{}, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return Response{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return Response{}, fmt.Errorf("ollama http %d: %s", resp.StatusCode, errorSnippet(data))
	}
	var out ollamaChatResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return Response{}, err
	}
	if out.Error != "" {
		return Response{}, fmt.Errorf("ollama: %s", out.Error)
	}
	modelOut := out.Model
	if modelOut == "" {
		modelOut = model
	}
	return Response{
		Content: out.Message.Content, Model: modelOut, Provider: p.name,
		PromptTokens: out.PromptEvalCount, CompletionTokens: out.EvalCount,
	}, nil
}

func (p *ollamaProvider) Stream(ctx context.Context, req Request, out chan<- string) error {
	model := req.Model
	if model == "" {
		model = p.model
	}
	body, err := json.Marshal(ollamaChatRequest{
		Model: model, Messages: NormalizeMessages(req), Stream: true, Options: buildOptions(req),
	})
	if err != nil {
		return err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL+"/api/chat", bytes.NewReader(body))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("User-Agent", "vulnera/1.0")
	resp, err := p.client.Do(httpReq)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("ollama http %d: %s", resp.StatusCode, errorSnippet(data))
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var chunk ollamaChatResponse
		if err := json.Unmarshal([]byte(line), &chunk); err != nil {
			continue
		}
		if chunk.Error != "" {
			return fmt.Errorf("ollama: %s", chunk.Error)
		}
		if chunk.Message.Content != "" {
			select {
			case out <- chunk.Message.Content:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		if chunk.Done {
			break
		}
	}
	return sc.Err()
}

type ollamaTagsResponse struct {
	Models []struct {
		Name string `json:"name"`
	} `json:"models"`
}

func (p *ollamaProvider) Models(ctx context.Context) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.baseURL+"/api/tags", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "vulnera/1.0")
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("ollama http %d: %s", resp.StatusCode, errorSnippet(data))
	}
	var tags ollamaTagsResponse
	if err := json.Unmarshal(data, &tags); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(tags.Models))
	for _, m := range tags.Models {
		if m.Name != "" {
			out = append(out, m.Name)
		}
	}
	return out, nil
}

func (p *ollamaProvider) Ping(ctx context.Context) error {
	_, err := p.Models(ctx)
	return err
}

func buildOptions(req Request) map[string]interface{} {
	opts := map[string]interface{}{}
	if req.MaxTokens > 0 {
		opts["num_predict"] = req.MaxTokens
	}
	if req.Temperature > 0 {
		opts["temperature"] = req.Temperature
	}
	if len(opts) == 0 {
		return nil
	}
	return opts
}

type openAIProvider struct {
	name      string
	kind      string
	baseURL   string
	apiKey    string
	model     string
	fastModel string
	external  bool
	headers   map[string]string
	client    *http.Client
}

func (p *openAIProvider) Name() string         { return p.name }
func (p *openAIProvider) Kind() string         { return p.kind }
func (p *openAIProvider) DefaultModel() string { return p.model }
func (p *openAIProvider) FastModel() string    { return p.fastModel }
func (p *openAIProvider) External() bool       { return p.external }

func (p *openAIProvider) chatURL() string {
	if strings.HasSuffix(p.baseURL, "/chat/completions") {
		return p.baseURL
	}
	return p.baseURL + "/chat/completions"
}

func (p *openAIProvider) modelsURL() string {
	base := strings.TrimSuffix(p.baseURL, "/chat/completions")
	return strings.TrimRight(base, "/") + "/models"
}

func (p *openAIProvider) setHeaders(req *http.Request) {
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "vulnera/1.0")
	if p.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+p.apiKey)
	}
	for k, v := range p.headers {
		if strings.TrimSpace(k) != "" {
			req.Header.Set(k, v)
		}
	}
}

type openAIChatRequest struct {
	Model       string    `json:"model"`
	Messages    []Message `json:"messages"`
	MaxTokens   int       `json:"max_tokens,omitempty"`
	Temperature float64   `json:"temperature,omitempty"`
	Stream      bool      `json:"stream,omitempty"`
}

type openAIChatResponse struct {
	Model   string `json:"model"`
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		Delta struct {
			Content string `json:"content"`
		} `json:"delta"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
		TotalTokens      int `json:"total_tokens"`
	} `json:"usage"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

func (p *openAIProvider) Complete(ctx context.Context, req Request) (Response, error) {
	model := req.Model
	if model == "" {
		model = p.model
	}
	if model == "" {
		return Response{}, fmt.Errorf("model is not configured for provider %s", p.name)
	}
	payload := openAIChatRequest{
		Model: model, Messages: NormalizeMessages(req),
		MaxTokens: req.MaxTokens, Temperature: req.Temperature,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return Response{}, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.chatURL(), bytes.NewReader(body))
	if err != nil {
		return Response{}, err
	}
	p.setHeaders(httpReq)
	resp, err := p.client.Do(httpReq)
	if err != nil {
		return Response{}, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return Response{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return Response{}, fmt.Errorf("%s http %d: %s", p.name, resp.StatusCode, errorSnippet(data))
	}
	var out openAIChatResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return Response{}, err
	}
	if out.Error != nil && out.Error.Message != "" {
		return Response{}, fmt.Errorf("%s: %s", p.name, out.Error.Message)
	}
	content := ""
	if len(out.Choices) > 0 {
		content = out.Choices[0].Message.Content
	}
	modelOut := out.Model
	if modelOut == "" {
		modelOut = model
	}
	return Response{
		Content: content, Model: modelOut, Provider: p.name,
		PromptTokens: out.Usage.PromptTokens, CompletionTokens: out.Usage.CompletionTokens,
		TotalTokens: out.Usage.TotalTokens, External: p.external,
	}, nil
}

func (p *openAIProvider) Stream(ctx context.Context, req Request, out chan<- string) error {
	model := req.Model
	if model == "" {
		model = p.model
	}
	body, err := json.Marshal(openAIChatRequest{
		Model: model, Messages: NormalizeMessages(req),
		MaxTokens: req.MaxTokens, Temperature: req.Temperature, Stream: true,
	})
	if err != nil {
		return err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.chatURL(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	p.setHeaders(httpReq)
	resp, err := p.client.Do(httpReq)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("%s http %d: %s", p.name, resp.StatusCode, errorSnippet(data))
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, ":") {
			continue
		}
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "[DONE]" {
			break
		}
		var chunk openAIChatResponse
		if err := json.Unmarshal([]byte(payload), &chunk); err != nil {
			continue
		}
		if chunk.Error != nil && chunk.Error.Message != "" {
			return fmt.Errorf("%s: %s", p.name, chunk.Error.Message)
		}
		if len(chunk.Choices) > 0 && chunk.Choices[0].Delta.Content != "" {
			select {
			case out <- chunk.Choices[0].Delta.Content:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	return sc.Err()
}

type openAIModelsResponse struct {
	Data []struct {
		ID string `json:"id"`
	} `json:"data"`
}

func (p *openAIProvider) Models(ctx context.Context) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.modelsURL(), nil)
	if err != nil {
		return nil, err
	}
	p.setHeaders(req)
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%s http %d: %s", p.name, resp.StatusCode, errorSnippet(data))
	}
	var out openAIModelsResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	models := make([]string, 0, len(out.Data))
	for _, m := range out.Data {
		if m.ID != "" {
			models = append(models, m.ID)
		}
	}
	if len(models) == 0 && p.model != "" {
		models = append(models, p.model)
	}
	return models, nil
}

func (p *openAIProvider) Ping(ctx context.Context) error {
	_, err := p.Models(ctx)
	return err
}

type anthropicProvider struct {
	name      string
	baseURL   string
	apiKey    string
	model     string
	fastModel string
	client    *http.Client
}

func (p *anthropicProvider) Name() string         { return p.name }
func (p *anthropicProvider) Kind() string         { return "external_anthropic" }
func (p *anthropicProvider) DefaultModel() string { return p.model }
func (p *anthropicProvider) FastModel() string    { return p.fastModel }
func (p *anthropicProvider) External() bool       { return true }

func (p *anthropicProvider) setHeaders(req *http.Request) {
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("anthropic-version", "2023-06-01")
	req.Header.Set("User-Agent", "vulnera/1.0")
	if p.apiKey != "" {
		req.Header.Set("x-api-key", p.apiKey)
	}
}

type anthropicRequest struct {
	Model       string    `json:"model"`
	System      string    `json:"system,omitempty"`
	Messages    []Message `json:"messages"`
	MaxTokens   int       `json:"max_tokens"`
	Temperature float64   `json:"temperature,omitempty"`
	Stream      bool      `json:"stream,omitempty"`
}

type anthropicResponse struct {
	Model   string `json:"model"`
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	Usage struct {
		InputTokens  int `json:"input_tokens"`
		OutputTokens int `json:"output_tokens"`
	} `json:"usage"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

func anthropicMessages(req Request) []Message {
	var out []Message
	for _, m := range NormalizeMessages(req) {
		if m.Role == "system" {
			continue
		}
		role := m.Role
		if role != "assistant" {
			role = "user"
		}
		out = append(out, Message{Role: role, Content: m.Content})
	}
	return out
}

func (p *anthropicProvider) Complete(ctx context.Context, req Request) (Response, error) {
	model := req.Model
	if model == "" {
		model = p.model
	}
	maxTokens := req.MaxTokens
	if maxTokens <= 0 {
		maxTokens = 1024
	}
	body, err := json.Marshal(anthropicRequest{
		Model: model, System: req.System, Messages: anthropicMessages(req),
		MaxTokens: maxTokens, Temperature: req.Temperature,
	})
	if err != nil {
		return Response{}, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL+"/messages", bytes.NewReader(body))
	if err != nil {
		return Response{}, err
	}
	p.setHeaders(httpReq)
	resp, err := p.client.Do(httpReq)
	if err != nil {
		return Response{}, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return Response{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return Response{}, fmt.Errorf("%s http %d: %s", p.name, resp.StatusCode, errorSnippet(data))
	}
	var out anthropicResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return Response{}, err
	}
	if out.Error != nil && out.Error.Message != "" {
		return Response{}, fmt.Errorf("%s: %s", p.name, out.Error.Message)
	}
	var b strings.Builder
	for _, c := range out.Content {
		b.WriteString(c.Text)
	}
	modelOut := out.Model
	if modelOut == "" {
		modelOut = model
	}
	return Response{
		Content: b.String(), Model: modelOut, Provider: p.name,
		PromptTokens: out.Usage.InputTokens, CompletionTokens: out.Usage.OutputTokens,
		External: true,
	}, nil
}

func (p *anthropicProvider) Stream(ctx context.Context, req Request, out chan<- string) error {
	resp, err := p.Complete(ctx, req)
	if err != nil {
		return err
	}
	select {
	case out <- resp.Content:
	case <-ctx.Done():
		return ctx.Err()
	}
	return nil
}

func (p *anthropicProvider) Models(ctx context.Context) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.baseURL+"/models", nil)
	if err != nil {
		return nil, err
	}
	p.setHeaders(req)
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%s http %d: %s", p.name, resp.StatusCode, errorSnippet(data))
	}
	var out struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	models := make([]string, 0, len(out.Data))
	for _, m := range out.Data {
		if m.ID != "" {
			models = append(models, m.ID)
		}
	}
	if len(models) == 0 && p.model != "" {
		models = append(models, p.model)
	}
	return models, nil
}

func (p *anthropicProvider) Ping(ctx context.Context) error {
	_, err := p.Models(ctx)
	return err
}

// BuildProvider constructs a provider from config. API key resolution and
// external-provider gating are handled by the router (and checked again here).
func BuildProvider(name string, pcfg config.AIProviderConfig, apiKey string, client *http.Client) (Provider, error) {
	if client == nil {
		client = defaultHTTP()
	}
	typ := strings.ToLower(strings.TrimSpace(pcfg.Type))
	external := pcfg.External || strings.HasPrefix(typ, "external")
	if external && !pcfg.External && (typ == "external_openai" || typ == "external_anthropic") {
		external = true
	}
	switch typ {
	case "ollama":
		return &ollamaProvider{
			name: name, baseURL: normalizeBase(pcfg.BaseURL, "http://127.0.0.1:11434"),
			model: pcfg.Model, fastModel: pcfg.FastModel, client: client,
		}, nil
	case "openai_compatible", "openai", "local_openai", "external_openai", "external":
		kind := "openai_compatible"
		if external {
			kind = "external_openai"
		}
		if typ == "external" {
			kind = "external_openai"
			external = true
		}
		return &openAIProvider{
			name: name, kind: kind, baseURL: normalizeBase(pcfg.BaseURL, "http://127.0.0.1:8000/v1"),
			apiKey: apiKey, model: pcfg.Model, fastModel: pcfg.FastModel,
			external: external, headers: pcfg.Headers, client: client,
		}, nil
	case "external_anthropic", "anthropic":
		return &anthropicProvider{
			name: name, baseURL: normalizeBase(pcfg.BaseURL, "https://api.anthropic.com/v1"),
			apiKey: apiKey, model: pcfg.Model, fastModel: pcfg.FastModel, client: client,
		}, nil
	default:
		return nil, fmt.Errorf("unsupported provider type %q", pcfg.Type)
	}
}
