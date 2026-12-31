// Package notify delivers alert messages to configured webhook channels:
// generic JSON webhooks (HMAC signed), Slack, Discord, Telegram and email.
package notify

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"
	"time"

	"vulnera/internal/model"
)

// Event names used by webhook subscriptions.
const (
	EventScanCompleted = "scan.completed"
	EventNewHigh       = "finding.new_high"
)

// Message is one alert to deliver.
type Message struct {
	Event   string
	Title   string
	Text    string
	Payload map[string]any
}

// Render returns the request URL, body and content type for a channel.
func Render(w *model.Webhook, msg Message) (string, []byte, string, error) {
	typ := strings.ToLower(strings.TrimSpace(w.Type))
	event := map[string]any{
		"event":     msg.Event,
		"title":     msg.Title,
		"text":      msg.Text,
		"data":      msg.Payload,
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	}
	switch typ {
	case "", "generic", "webhook":
		b, err := json.Marshal(event)
		return w.URL, b, "application/json", err
	case "slack":
		b, err := json.Marshal(map[string]any{"text": "*" + msg.Title + "*\n" + msg.Text})
		return w.URL, b, "application/json", err
	case "discord":
		b, err := json.Marshal(map[string]any{"content": "**" + msg.Title + "**\n" + msg.Text})
		return w.URL, b, "application/json", err
	case "telegram":
		if w.URL == "" || w.ChatID == "" {
			return "", nil, "", fmt.Errorf("telegram webhook requires url (bot API sendMessage endpoint) and chat_id")
		}
		b, err := json.Marshal(map[string]any{
			"chat_id": w.ChatID,
			"text":    msg.Title + "\n" + msg.Text,
		})
		return w.URL, b, "application/json", err
	case "email":
		to, subject, body, err := emailMessage(w, msg)
		return to, []byte(body), subject, err
	default:
		return "", nil, "", fmt.Errorf("unsupported webhook type %q", w.Type)
	}
}

// Send delivers one message. It returns a short status string and any error.
func Send(w *model.Webhook, msg Message) (string, error) {
	typ := strings.ToLower(strings.TrimSpace(w.Type))
	if typ == "email" {
		return sendEmail(w, msg)
	}
	target, body, contentType, err := Render(w, msg)
	if err != nil {
		return "error", err
	}
	if target == "" {
		return "error", fmt.Errorf("webhook url is empty")
	}
	req, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return "error", err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", "vulnera-alerts/1.0")
	req.Header.Set("X-Vulnera-Event", msg.Event)
	if w.Secret != "" {
		mac := hmac.New(sha256.New, []byte(w.Secret))
		mac.Write(body)
		sig := hex.EncodeToString(mac.Sum(nil))
		req.Header.Set("X-Vulnera-Signature", "sha256="+sig)
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "error", err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Sprintf("http_%d", resp.StatusCode), fmt.Errorf("webhook endpoint returned HTTP %d", resp.StatusCode)
	}
	return fmt.Sprintf("ok_%d", resp.StatusCode), nil
}

// emailMessage parses the recipient from the webhook url query (?to=).
func emailMessage(w *model.Webhook, msg Message) (string, string, string, error) {
	u, err := url.Parse(w.URL)
	if err != nil {
		return "", "", "", fmt.Errorf("invalid smtp url: %w", err)
	}
	to := u.Query().Get("to")
	if to == "" {
		return "", "", "", fmt.Errorf("email webhook url must include ?to=recipient@example.com")
	}
	subject := msg.Title
	body := msg.Text + "\r\n\r\n" + extractSummary(msg.Payload)
	return to, subject, body, nil
}

func sendEmail(w *model.Webhook, msg Message) (string, error) {
	to, subject, body, err := emailMessage(w, msg)
	if err != nil {
		return "error", err
	}
	u, err := url.Parse(w.URL)
	if err != nil {
		return "error", err
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "25"
	}
	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	from := u.Query().Get("from")
	if from == "" {
		from = user
	}
	if from == "" {
		from = "vulnera@localhost"
	}
	header := "From: " + from + "\r\nTo: " + to + "\r\nSubject: " + subject + "\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
	addr := host + ":" + port
	var auth smtp.Auth
	if user != "" {
		auth = smtp.PlainAuth("", user, pass, host)
	}
	// Optional implicit TLS (smtps) when the scheme is smtps.
	if u.Scheme == "smtps" || u.Query().Get("tls") == "1" {
		return sendSMTPTLS(addr, host, from, []string{to}, []byte(header+body), user, pass)
	}
	if err := smtp.SendMail(addr, auth, from, []string{to}, []byte(header+body)); err != nil {
		return "error", err
	}
	return "ok_smtp", nil
}

func extractSummary(payload map[string]any) string {
	b, _ := json.MarshalIndent(payload, "", "  ")
	return string(b)
}

// EventWanted reports whether a webhook subscribes to an event.
func EventWanted(w *model.Webhook, event string) bool {
	if len(w.Events) == 0 {
		return true
	}
	for _, e := range w.Events {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "*" || e == "all" || e == strings.ToLower(event) {
			return true
		}
	}
	return false
}

// ValidateType lists supported types for error messages and settings UIs.
func ValidateType(t string) bool {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "", "generic", "webhook", "slack", "discord", "telegram", "email":
		return true
	}
	return false
}

// ParseEvents normalizes a comma separated list or array of event names.
func ParseEvents(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func sendSMTPTLS(addr, host, from string, to []string, msg []byte, user, pass string) (string, error) {
	tmp := strings.Split(addr, ":")
	hostOnly := tmp[0]
	// Minimal STARTTLS-free implicit TLS client.
	conn, err := tlsDial(hostOnly, addr)
	if err != nil {
		return "error", err
	}
	c, err := smtp.NewClient(conn, hostOnly)
	if err != nil {
		conn.Close()
		return "error", err
	}
	defer c.Close()
	if user != "" {
		if err := c.Auth(smtp.PlainAuth("", user, pass, hostOnly)); err != nil {
			return "error", err
		}
	}
	if err := c.Mail(from); err != nil {
		return "error", err
	}
	for _, rcpt := range to {
		if err := c.Rcpt(rcpt); err != nil {
			return "error", err
		}
	}
	wc, err := c.Data()
	if err != nil {
		return "error", err
	}
	if _, err := wc.Write(msg); err != nil {
		return "error", err
	}
	if err := wc.Close(); err != nil {
		return "error", err
	}
	_ = c.Quit()
	return "ok_smtp", nil
}

var _ = strconv.Itoa
