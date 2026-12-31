package notify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"vulnera/internal/model"
)

func TestGenericWebhookSignatureAndPayload(t *testing.T) {
	var gotSig, gotEvent string
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-Vulnera-Signature")
		gotEvent = r.Header.Get("X-Vulnera-Event")
		body, _ = io.ReadAll(r.Body)
		w.WriteHeader(200)
	}))
	defer srv.Close()
	wh := &model.Webhook{Type: "generic", URL: srv.URL, Secret: "s3cret", Enabled: true}
	msg := Message{Event: EventNewHigh, Title: "New high", Text: "details", Payload: map[string]any{"scan_id": "scan_1"}}
	status, err := Send(wh, msg)
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	if status != "ok_200" {
		t.Fatalf("status = %s", status)
	}
	mac := hmac.New(sha256.New, []byte("s3cret"))
	mac.Write(body)
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig != want {
		t.Fatalf("signature mismatch: got %q want %q", gotSig, want)
	}
	if gotEvent != EventNewHigh {
		t.Fatalf("event header = %q", gotEvent)
	}
	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil || decoded["event"] != EventNewHigh {
		t.Fatalf("body = %s err=%v", body, err)
	}
}

func TestSlackAndValidation(t *testing.T) {
	wh := &model.Webhook{Type: "slack", URL: "https://hooks.slack.com/services/x"}
	_, body, ct, err := Render(wh, Message{Event: EventScanCompleted, Title: "Scan done", Text: "1 finding"})
	if err != nil || ct != "application/json" {
		t.Fatalf("slack render err=%v ct=%s", err, ct)
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil || m["text"] == "" {
		t.Fatalf("slack body = %s", body)
	}
	if !EventWanted(&model.Webhook{Events: []string{"scan.completed"}}, EventScanCompleted) || EventWanted(&model.Webhook{Events: []string{"scan.completed"}}, EventNewHigh) {
		t.Fatal("event subscription matching wrong")
	}
	if ValidateType("carrier-pigeon") {
		t.Fatal("unknown type accepted")
	}
}
