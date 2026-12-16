package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/sandclave/sandclave/internal/config"
	"github.com/sandclave/sandclave/internal/core/media"
)

const defaultSystemOneBase = "https://api.typesafe.ai/v1"

// DecisionChoice describes one discrete option for a "choice" decision question.
type DecisionChoice struct {
	Value       string `json:"value"`
	Description string `json:"description,omitempty"`
}

// DecisionLevel describes one ordered rubric level for a "score" decision question.
type DecisionLevel struct {
	Label       string `json:"label"`
	Description string `json:"description,omitempty"`
}

// DecisionQuestion is a provider-neutral closed-set question evaluated in a
// single forward pass by a decision model.
type DecisionQuestion struct {
	Name         string            `json:"name"`
	Type         string            `json:"type"` // boolean | choice | score (also accepts noul, predicate)
	Instructions string            `json:"instructions"`
	Criteria     map[string]string `json:"criteria,omitempty"`
	Choices      []DecisionChoice  `json:"choices,omitempty"`
	Levels       []DecisionLevel   `json:"levels,omitempty"`
}

// DecisionRequest is a provider-neutral decision evaluation request.
type DecisionRequest struct {
	Input     any                `json:"input,omitempty"`
	Parts     []media.Part       `json:"parts,omitempty"`
	Questions []DecisionQuestion `json:"questions"`
}

// DecisionAnswer is one normalized answer returned by a decision model.
type DecisionAnswer struct {
	Name          string             `json:"name"`
	Type          string             `json:"type"`
	Value         *bool              `json:"value,omitempty"`
	Probability   *float64           `json:"probability,omitempty"`
	Choice        string             `json:"choice,omitempty"`
	Score         *float64           `json:"score,omitempty"`
	Legend        []string           `json:"legend,omitempty"`
	Probabilities map[string]float64 `json:"probabilities,omitempty"`
	Confidence    *float64           `json:"confidence,omitempty"`
}

// DecisionResult holds the normalized answers and token usage for one Decide call.
type DecisionResult struct {
	Model   string                    `json:"model"`
	Answers map[string]DecisionAnswer `json:"answers"`
	Usage   Usage                     `json:"usage"`
}

// IsDecisionModel reports whether cfg targets a dedicated decision endpoint or a
// known decision model family (gpt-6-luna, gemini-decision-*, jev-*).
func IsDecisionModel(cfg config.Model) bool {
	if config.IsDecisionProvider(cfg.Provider) {
		return true
	}
	m := strings.ToLower(strings.TrimSpace(cfg.Model))
	return strings.HasPrefix(m, "gpt-6-luna") ||
		strings.Contains(m, "decision") ||
		strings.HasPrefix(m, "jev-")
}

// Decide evaluates a batch of closed-set questions (boolean, choice, score)
// against an input using OpenAI /v1/decisions, Gemini /v1beta/decisions, or
// Jev SystemOne /v1/systemone.
func (m *Manager) Decide(ctx context.Context, model string, req DecisionRequest) (DecisionResult, error) {
	cfg, err := m.resolveModel(ctx, model)
	if err != nil {
		return DecisionResult{}, err
	}
	normReq, err := normalizeDecisionRequest(req)
	if err != nil {
		return DecisionResult{}, err
	}

	var out DecisionResult
	err = m.doWithRetry(ctx, cfg, "decide", func(ctx context.Context, cfg config.Model) (bool, error) {
		res, retryable, err := openDecide(ctx, m.clientForModel(ctx, model), cfg, normReq)
		if err != nil {
			return retryable, err
		}
		out = res
		return false, nil
	})
	if err != nil {
		return DecisionResult{}, err
	}
	return out, nil
}

func normalizeDecisionRequest(req DecisionRequest) (DecisionRequest, error) {
	if len(req.Parts) == 0 {
		if req.Input == nil {
			return DecisionRequest{}, fmt.Errorf("decide: input is required")
		}
		if s, ok := req.Input.(string); ok && strings.TrimSpace(s) == "" {
			return DecisionRequest{}, fmt.Errorf("decide: input cannot be empty")
		}
	}
	if len(req.Questions) == 0 {
		return DecisionRequest{}, fmt.Errorf("decide: at least one question is required")
	}

	seen := make(map[string]bool, len(req.Questions))
	normQs := make([]DecisionQuestion, 0, len(req.Questions))
	for _, q := range req.Questions {
		q.Name = strings.TrimSpace(q.Name)
		if q.Name == "" {
			return DecisionRequest{}, fmt.Errorf("decide: every question requires a non-empty name")
		}
		if seen[q.Name] {
			return DecisionRequest{}, fmt.Errorf("decide: duplicate question name %q", q.Name)
		}
		seen[q.Name] = true

		q.Instructions = strings.TrimSpace(q.Instructions)
		if q.Instructions == "" {
			return DecisionRequest{}, fmt.Errorf("decide: question %q requires instructions", q.Name)
		}

		switch strings.ToLower(strings.TrimSpace(q.Type)) {
		case "", "boolean", "bool", "noul", "predicate":
			q.Type = "boolean"
		case "choice":
			q.Type = "choice"
			if len(q.Choices) == 0 && len(q.Criteria) > 0 {
				keys := make([]string, 0, len(q.Criteria))
				for k := range q.Criteria {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					q.Choices = append(q.Choices, DecisionChoice{Value: k, Description: q.Criteria[k]})
				}
			}
			if len(q.Choices) < 2 {
				return DecisionRequest{}, fmt.Errorf("decide: choice question %q requires at least 2 choices", q.Name)
			}
		case "score":
			q.Type = "score"
			if len(q.Levels) == 0 && len(q.Criteria) > 0 {
				keys := make([]string, 0, len(q.Criteria))
				for k := range q.Criteria {
					keys = append(keys, k)
				}
				sort.Slice(keys, func(i, j int) bool {
					ni, ei := strconv.Atoi(keys[i])
					nj, ej := strconv.Atoi(keys[j])
					if ei == nil && ej == nil {
						return ni < nj
					}
					return keys[i] < keys[j]
				})
				for _, k := range keys {
					q.Levels = append(q.Levels, DecisionLevel{Label: k, Description: q.Criteria[k]})
				}
			}
			if len(q.Levels) < 2 {
				return DecisionRequest{}, fmt.Errorf("decide: score question %q requires at least 2 levels", q.Name)
			}
		default:
			return DecisionRequest{}, fmt.Errorf("decide: question %q has unsupported type %q (want boolean, choice, or score)", q.Name, q.Type)
		}

		normQs = append(normQs, q)
	}

	req.Questions = normQs
	return req, nil
}

func openDecide(ctx context.Context, client *http.Client, cfg config.Model, req DecisionRequest) (DecisionResult, bool, error) {
	switch cfg.Provider {
	case "openai-decisions", "openai", "openai-responses":
		return openaiDecideHTTP(ctx, client, cfg, req)
	case "gemini-decisions", "gemini":
		return geminiDecideHTTP(ctx, client, cfg, req)
	case "systemone":
		return systemOneDecideHTTP(ctx, client, cfg, req)
	default:
		return DecisionResult{}, false, fmt.Errorf("provider %q does not support decisions (use openai-decisions, gemini-decisions, or systemone)", cfg.Provider)
	}
}

func endpointURL(base, suffix string) string {
	b := strings.TrimRight(strings.TrimSpace(base), "/")
	if strings.HasSuffix(b, suffix) {
		return b
	}
	return b + suffix
}

func boolPtr(v bool) *bool        { return &v }
func floatPtr(v float64) *float64 { return &v }

func boolConfidence(p float64) float64 {
	return math.Max(p, 1.0-p)
}

func parseProbabilities(raw json.RawMessage, legend []string, levels []DecisionLevel) map[string]float64 {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if trimmed[0] == '{' {
		var m map[string]float64
		if err := json.Unmarshal(trimmed, &m); err == nil && len(m) > 0 {
			return m
		}
		return nil
	}
	if trimmed[0] == '[' {
		var arr []float64
		if err := json.Unmarshal(trimmed, &arr); err == nil && len(arr) > 0 {
			m := make(map[string]float64, len(arr))
			for i, p := range arr {
				key := strconv.Itoa(i)
				if i < len(legend) && legend[i] != "" {
					key = legend[i]
				} else if i < len(levels) && levels[i].Label != "" {
					key = levels[i].Label
				}
				m[key] = p
			}
			return m
		}
	}
	return nil
}

func doJSONPost(ctx context.Context, client *http.Client, url string, headers map[string]string, body any) ([]byte, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(mustJSON(body)))
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("content-type", "application/json")
	for k, v := range headers {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, true, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, true, err
	}
	if resp.StatusCode != http.StatusOK {
		retryable, serr := statusError(resp.StatusCode, raw)
		return nil, retryable, fmt.Errorf("%s -> %w", url, serr)
	}
	return raw, false, nil
}

// ---- OpenAI /v1/decisions --------------------------------------------------

func openaiDecisionInput(req DecisionRequest) (any, error) {
	if len(req.Parts) == 0 {
		return req.Input, nil
	}
	content := make([]map[string]any, 0, len(req.Parts))
	for _, p := range req.Parts {
		switch p.Type {
		case "text":
			if p.Text != "" {
				content = append(content, map[string]any{"type": "input_text", "text": p.Text})
			}
		case "image":
			imgURL := p.URL
			if p.Data != "" {
				imgURL = dataURI(p)
			}
			if imgURL == "" {
				return nil, fmt.Errorf("openai-decisions: image part requires data or url")
			}
			content = append(content, map[string]any{"type": "input_image", "image_url": imgURL})
		case "file":
			if p.Data != "" {
				content = append(content, map[string]any{"type": "input_file", "file_data": dataURI(p)})
			} else if p.URL != "" {
				content = append(content, map[string]any{"type": "input_file", "file_url": p.URL})
			} else {
				return nil, fmt.Errorf("openai-decisions: file part requires data or url")
			}
		default:
			return nil, fmt.Errorf("openai-decisions: unsupported media part type %q", p.Type)
		}
	}
	return content, nil
}

func openaiDecideHTTP(ctx context.Context, client *http.Client, cfg config.Model, req DecisionRequest) (DecisionResult, bool, error) {
	input, err := openaiDecisionInput(req)
	if err != nil {
		return DecisionResult{}, false, err
	}

	questions := make([]map[string]any, 0, len(req.Questions))
	for _, q := range req.Questions {
		item := map[string]any{
			"name":         q.Name,
			"instructions": q.Instructions,
		}
		switch q.Type {
		case "boolean":
			item["type"] = "predicate"
			if tDesc, fDesc := strings.TrimSpace(q.Criteria["true"]), strings.TrimSpace(q.Criteria["false"]); tDesc != "" || fDesc != "" {
				var extra []string
				if tDesc != "" {
					extra = append(extra, "true: "+tDesc)
				}
				if fDesc != "" {
					extra = append(extra, "false: "+fDesc)
				}
				item["instructions"] = q.Instructions + " (" + strings.Join(extra, "; ") + ")"
			}
		case "choice":
			item["type"] = "choice"
			choices := make([]map[string]string, 0, len(q.Choices))
			for _, c := range q.Choices {
				entry := map[string]string{"value": c.Value}
				if c.Description != "" {
					entry["description"] = c.Description
				}
				choices = append(choices, entry)
			}
			item["choices"] = choices
		case "score":
			item["type"] = "score"
			levels := make([]map[string]string, 0, len(q.Levels))
			for _, lv := range q.Levels {
				entry := map[string]string{"label": lv.Label}
				if lv.Description != "" {
					entry["description"] = lv.Description
				}
				levels = append(levels, entry)
			}
			item["levels"] = levels
		}
		questions = append(questions, item)
	}

	url := endpointURL(resolveBase(cfg, "https://api.openai.com/v1"), "/decisions")
	headers := map[string]string{}
	if cfg.APIKey != "" {
		headers["authorization"] = "Bearer " + cfg.APIKey
	}

	raw, retryable, err := doJSONPost(ctx, client, url, headers, map[string]any{
		"model":     cfg.Model,
		"input":     input,
		"questions": questions,
	})
	if err != nil {
		return DecisionResult{}, retryable, err
	}

	var parsed struct {
		Model   string `json:"model"`
		Answers []struct {
			Type          string             `json:"type"`
			Name          string             `json:"name"`
			Probability   *float64           `json:"probability"`
			Choice        string             `json:"choice"`
			Score         *float64           `json:"score"`
			Probabilities map[string]float64 `json:"probabilities"`
			Confidence    *float64           `json:"confidence"`
		} `json:"answers"`
		Usage struct {
			InputTokens        int `json:"input_tokens"`
			OutputTokens       int `json:"output_tokens"`
			InputTokensDetails struct {
				CachedTokens     int `json:"cached_tokens"`
				CacheWriteTokens int `json:"cache_write_tokens"`
			} `json:"input_tokens_details"`
			OutputTokensDetails struct {
				ReasoningTokens int `json:"reasoning_tokens"`
			} `json:"output_tokens_details"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return DecisionResult{}, false, fmt.Errorf("openai-decisions: decode response: %w", err)
	}

	qByName := make(map[string]DecisionQuestion, len(req.Questions))
	for _, q := range req.Questions {
		qByName[q.Name] = q
	}

	answers := make(map[string]DecisionAnswer, len(parsed.Answers))
	for _, a := range parsed.Answers {
		q := qByName[a.Name]
		ans := DecisionAnswer{
			Name:          a.Name,
			Type:          q.Type,
			Probabilities: a.Probabilities,
			Confidence:    a.Confidence,
		}
		if ans.Type == "" {
			switch a.Type {
			case "predicate", "noul":
				ans.Type = "boolean"
			default:
				ans.Type = a.Type
			}
		}
		switch ans.Type {
		case "boolean":
			if a.Probability != nil {
				p := *a.Probability
				ans.Probability = floatPtr(p)
				ans.Value = boolPtr(p >= 0.5)
				if ans.Confidence == nil {
					ans.Confidence = floatPtr(boolConfidence(p))
				}
			}
		case "choice":
			ans.Choice = a.Choice
			if ans.Confidence == nil && ans.Choice != "" && len(ans.Probabilities) > 0 {
				if p, ok := ans.Probabilities[ans.Choice]; ok {
					ans.Confidence = floatPtr(p)
				}
			}
		case "score":
			ans.Score = a.Score
			if len(q.Levels) > 0 {
				ans.Legend = make([]string, len(q.Levels))
				for i, lv := range q.Levels {
					ans.Legend[i] = lv.Label
				}
			}
		}
		answers[a.Name] = ans
	}

	resModel := parsed.Model
	if resModel == "" {
		resModel = cfg.Model
	}
	return DecisionResult{
		Model:   resModel,
		Answers: answers,
		Usage: Usage{
			Input:      parsed.Usage.InputTokens,
			Output:     parsed.Usage.OutputTokens,
			Cached:     parsed.Usage.InputTokensDetails.CachedTokens,
			CacheWrite: parsed.Usage.InputTokensDetails.CacheWriteTokens,
			Reasoning:  parsed.Usage.OutputTokensDetails.ReasoningTokens,
		},
	}, false, nil
}

// ---- Gemini /v1beta/decisions ----------------------------------------------

func geminiDecisionInput(req DecisionRequest) (any, error) {
	if len(req.Parts) == 0 {
		return req.Input, nil
	}
	parts := make([]map[string]any, 0, len(req.Parts))
	for _, p := range req.Parts {
		switch p.Type {
		case "text":
			if p.Text != "" {
				parts = append(parts, map[string]any{"type": "text", "text": p.Text})
			}
		case "image", "audio", "video", "file":
			partType := p.Type
			if partType == "file" {
				partType = "document"
			}
			entry := map[string]any{"type": partType}
			if p.Data != "" {
				entry["data"] = p.Data
				if p.MIME != "" {
					entry["mime_type"] = p.MIME
				}
			} else if p.URL != "" {
				entry["uri"] = p.URL
				if p.MIME != "" {
					entry["mime_type"] = p.MIME
				}
			} else {
				return nil, fmt.Errorf("gemini-decisions: %s part requires data or url", p.Type)
			}
			parts = append(parts, entry)
		default:
			return nil, fmt.Errorf("gemini-decisions: unsupported media part type %q", p.Type)
		}
	}
	return parts, nil
}

func buildMapQuestions(qs []DecisionQuestion) map[string]map[string]any {
	out := make(map[string]map[string]any, len(qs))
	for _, q := range qs {
		entry := map[string]any{
			"instructions": q.Instructions,
		}
		switch q.Type {
		case "boolean":
			entry["type"] = "noul"
			if len(q.Criteria) > 0 {
				entry["criteria"] = q.Criteria
			}
		case "choice":
			entry["type"] = "choice"
			crit := make(map[string]string, len(q.Choices))
			for _, c := range q.Choices {
				if c.Description != "" {
					crit[c.Value] = c.Description
				} else {
					crit[c.Value] = c.Value
				}
			}
			entry["criteria"] = crit
		case "score":
			entry["type"] = "score"
			crit := make([]string, 0, len(q.Levels))
			for _, lv := range q.Levels {
				if lv.Description != "" && lv.Label != "" {
					crit = append(crit, lv.Label+": "+lv.Description)
				} else if lv.Description != "" {
					crit = append(crit, lv.Description)
				} else {
					crit = append(crit, lv.Label)
				}
			}
			entry["criteria"] = crit
		}
		out[q.Name] = entry
	}
	return out
}

type rawDecisionAnswer struct {
	Type          string          `json:"type"`
	Noul          *float64        `json:"noul"`
	Choice        string          `json:"choice"`
	Score         *float64        `json:"score"`
	Legend        []string        `json:"legend"`
	Probabilities json.RawMessage `json:"probabilities"`
	Confidence    *float64        `json:"confidence"`
}

func mapRawAnswers(raw map[string]rawDecisionAnswer, qs []DecisionQuestion) map[string]DecisionAnswer {
	qByName := make(map[string]DecisionQuestion, len(qs))
	for _, q := range qs {
		qByName[q.Name] = q
	}
	out := make(map[string]DecisionAnswer, len(raw))
	for name, a := range raw {
		q := qByName[name]
		ansType := q.Type
		if ansType == "" {
			if a.Type == "noul" || a.Type == "predicate" {
				ansType = "boolean"
			} else {
				ansType = a.Type
			}
		}
		probs := parseProbabilities(a.Probabilities, a.Legend, q.Levels)
		ans := DecisionAnswer{
			Name:          name,
			Type:          ansType,
			Legend:        a.Legend,
			Probabilities: probs,
			Confidence:    a.Confidence,
		}
		switch ansType {
		case "boolean":
			if a.Noul != nil {
				p := *a.Noul
				ans.Probability = floatPtr(p)
				ans.Value = boolPtr(p >= 0.5)
				if ans.Confidence == nil {
					ans.Confidence = floatPtr(boolConfidence(p))
				}
			}
		case "choice":
			ans.Choice = a.Choice
			if ans.Confidence == nil && ans.Choice != "" && len(probs) > 0 {
				if p, ok := probs[ans.Choice]; ok {
					ans.Confidence = floatPtr(p)
				}
			}
		case "score":
			ans.Score = a.Score
		}
		out[name] = ans
	}
	return out
}

func geminiDecideHTTP(ctx context.Context, client *http.Client, cfg config.Model, req DecisionRequest) (DecisionResult, bool, error) {
	input, err := geminiDecisionInput(req)
	if err != nil {
		return DecisionResult{}, false, err
	}

	url := endpointURL(resolveBase(cfg, defaultGeminiBase), "/decisions")
	headers := map[string]string{}
	if cfg.APIKey != "" {
		headers["x-goog-api-key"] = cfg.APIKey
	}

	raw, retryable, err := doJSONPost(ctx, client, url, headers, map[string]any{
		"model":     cfg.Model,
		"input":     input,
		"questions": buildMapQuestions(req.Questions),
	})
	if err != nil {
		return DecisionResult{}, retryable, err
	}

	var parsed struct {
		Model         string                       `json:"model"`
		Answers       map[string]rawDecisionAnswer `json:"answers"`
		UsageMetadata *struct {
			InputTokens             int `json:"input_tokens"`
			OutputTokens            int `json:"output_tokens"`
			CachedTokens            int `json:"cached_tokens"`
			PromptTokenCount        int `json:"prompt_token_count"`
			CandidatesTokenCount    int `json:"candidates_token_count"`
			CachedContentTokenCount int `json:"cached_content_token_count"`
		} `json:"usage_metadata"`
		Usage *struct {
			InputTokens  int `json:"input_tokens"`
			OutputTokens int `json:"output_tokens"`
			CachedTokens int `json:"cached_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return DecisionResult{}, false, fmt.Errorf("gemini-decisions: decode response: %w", err)
	}

	var usage Usage
	if parsed.UsageMetadata != nil {
		usage.Input = parsed.UsageMetadata.InputTokens
		if usage.Input == 0 {
			usage.Input = parsed.UsageMetadata.PromptTokenCount
		}
		usage.Output = parsed.UsageMetadata.OutputTokens
		if usage.Output == 0 {
			usage.Output = parsed.UsageMetadata.CandidatesTokenCount
		}
		usage.Cached = parsed.UsageMetadata.CachedTokens
		if usage.Cached == 0 {
			usage.Cached = parsed.UsageMetadata.CachedContentTokenCount
		}
	} else if parsed.Usage != nil {
		usage.Input = parsed.Usage.InputTokens
		usage.Output = parsed.Usage.OutputTokens
		usage.Cached = parsed.Usage.CachedTokens
	}

	resModel := parsed.Model
	if resModel == "" {
		resModel = cfg.Model
	}
	return DecisionResult{
		Model:   resModel,
		Answers: mapRawAnswers(parsed.Answers, req.Questions),
		Usage:   usage,
	}, false, nil
}

// ---- Jev SystemOne /v1/systemone -------------------------------------------

func systemOneState(req DecisionRequest) (any, error) {
	if len(req.Parts) == 0 {
		return req.Input, nil
	}
	var texts []string
	for _, p := range req.Parts {
		if p.Type != "text" {
			return nil, fmt.Errorf("systemone does not support binary %s media parts; pass text or structured JSON state", p.Type)
		}
		if p.Text != "" {
			texts = append(texts, p.Text)
		}
	}
	return strings.Join(texts, "\n"), nil
}

func systemOneDecideHTTP(ctx context.Context, client *http.Client, cfg config.Model, req DecisionRequest) (DecisionResult, bool, error) {
	state, err := systemOneState(req)
	if err != nil {
		return DecisionResult{}, false, err
	}

	url := endpointURL(resolveBase(cfg, defaultSystemOneBase), "/systemone")
	headers := map[string]string{}
	if cfg.APIKey != "" {
		headers["authorization"] = "Bearer " + cfg.APIKey
	}

	raw, retryable, err := doJSONPost(ctx, client, url, headers, map[string]any{
		"model":     cfg.Model,
		"state":     state,
		"questions": buildMapQuestions(req.Questions),
	})
	if err != nil {
		return DecisionResult{}, retryable, err
	}

	var parsed struct {
		Model   string                       `json:"model"`
		Answers map[string]rawDecisionAnswer `json:"answers"`
		Usage   struct {
			InputTokens  int `json:"input_tokens"`
			OutputTokens int `json:"output_tokens"`
			CachedTokens int `json:"cached_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return DecisionResult{}, false, fmt.Errorf("systemone: decode response: %w", err)
	}

	resModel := parsed.Model
	if resModel == "" {
		resModel = cfg.Model
	}
	return DecisionResult{
		Model:   resModel,
		Answers: mapRawAnswers(parsed.Answers, req.Questions),
		Usage: Usage{
			Input:  parsed.Usage.InputTokens,
			Output: parsed.Usage.OutputTokens,
			Cached: parsed.Usage.CachedTokens,
		},
	}, false, nil
}
