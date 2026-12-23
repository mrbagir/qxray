package redact

import (
	"encoding/json"
	"strings"
	"testing"
)

func FuzzRedactJSON(f *testing.F) {
	f.Add("secret_val_1", "visible_note")
	f.Add(`my\"quoted\secret`, "normal")
	f.Add("Basic dXNlcjpzZWNyZXQ=", "ok")
	f.Add("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", "hello")

	f.Fuzz(func(t *testing.T, secret, safe string) {
		canary := "CANARY_" + strings.ReplaceAll(strings.TrimSpace(secret), `"`, "")
		if len(canary) < 10 {
			canary += "1234567890"
		}
		payload := map[string]any{
			"password":      canary,
			"Authorization": []string{"Basic " + canary, "Bearer " + canary},
			"api_key":       []string{canary},
			"note":          safe,
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			return
		}
		out := JSON(raw)
		if !json.Valid(out) {
			t.Fatalf("redacted JSON is invalid:\n%s", string(out))
		}
		if strings.Contains(string(out), canary) {
			t.Fatalf("canary secret leaked in JSON redaction:\n%s", string(out))
		}
	})
}

func FuzzRedactText(f *testing.F) {
	f.Add("SuperSecretPass99")
	f.Add("AbCdEfGhIjKlMnOpQrStUvWx")

	f.Fuzz(func(t *testing.T, raw string) {
		// Restrict canary to token-safe characters so it matches secret token grammars cleanly.
		var b strings.Builder
		for _, r := range raw {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
				b.WriteRune(r)
			}
		}
		canary := "TOK" + b.String()
		if len(canary) < 14 {
			canary += "ABCDEF12345678"
		}
		inputs := []string{
			"Authorization: Bearer " + canary,
			"Authorization:[Basic " + canary + "]",
			"postgres://user:" + canary + "@10.0.0.1:5432/app",
			"password=" + canary + " ok=true",
		}
		for _, in := range inputs {
			out := Text(in)
			if strings.Contains(out, canary) {
				t.Fatalf("canary %q leaked in Text(%q) => %q", canary, in, out)
			}
		}
	})
}
