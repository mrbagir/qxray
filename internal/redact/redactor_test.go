package redact

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestText(t *testing.T) {
	cases := []struct {
		name   string
		in     string
		forbid string
		want   string
	}{
		{name: "jwt_token", in: `auth="eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"`, forbid: "eyJhbGciOiJIUzI1NiJ9", want: "<JWT_REDACTED>"},
		{name: "truncated_jwt_token", in: `failed to verify token 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJleHAiOjE3OTcyMjUwMzksImlhdCI6MTc5NzIyMzIzOQ...`, forbid: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", want: "<JWT_REDACTED>"},
		{name: "bearer_token", in: "Authorization: Bearer supersecretvalue123456", forbid: "supersecretvalue123456", want: "<TOKEN_REDACTED>"},
		{name: "postgres_dsn", in: "postgres://admin:MyS3cr3t!Pass@10.0.0.1:5432/appdb", forbid: "MyS3cr3t!Pass", want: "postgres://admin:<REDACTED>@10.0.0.1:5432/appdb"},
		{name: "mysql_url", in: "mysql://admin:MySQLPass99!@10.0.0.2:3306/orders", forbid: "MySQLPass99!", want: "mysql://admin:<REDACTED>@10.0.0.2:3306/orders"},
		{name: "mysql_tcp_dsn", in: "appuser:TcpPass88!@tcp(10.0.0.2:3306)/orders?parseTime=true", forbid: "TcpPass88!", want: "appuser:<REDACTED>@tcp(10.0.0.2:3306)/orders?parseTime=true"},
		{name: "kv_password", in: `{"password":"secretValue99","user":"alice"}`, forbid: "secretValue99", want: "<REDACTED>"},
		{name: "kv_auth_p", in: "request with auth_u: svcuser and auth_p: S3cr3tPass123, compass: north", forbid: "S3cr3tPass123", want: "request with auth_u: svcuser and auth_p: <REDACTED>, compass: north"},
		{name: "x_api_key", in: `{"x-api-key":"SUPER_XAPI_KEY_9999"}`, forbid: "SUPER_XAPI_KEY_9999", want: "<REDACTED>"},
		{name: "cookie_header", in: "Cookie: session_id=SECRET_COOKIE_8888; JSESSIONID=SECRET_JSESS_7777", forbid: "SECRET_COOKIE_8888", want: "Cookie: <COOKIE_REDACTED>"},
		{name: "client_secret", in: "client_secret=CLIENT_SEC_6666", forbid: "CLIENT_SEC_6666", want: "client_secret=<REDACTED>"},
		{name: "bare_token_and_pass", in: "token=PLAIN_TOK_5555 pass=SHORT_PASS_4444", forbid: "PLAIN_TOK_5555", want: "token=<REDACTED> pass=<REDACTED>"},
		{name: "curl_basic_auth", in: "curl -u myuser:MyCurlPass3333 https://api.example.local/pay", forbid: "MyCurlPass3333", want: "curl -u myuser:<REDACTED> https://api.example.local/pay"},
		{name: "https_url_creds", in: "https://user:UrlPass2222@api.example.com/v1/pay", forbid: "UrlPass2222", want: "https://user:<REDACTED>@api.example.com/v1/pay"},
		{name: "go_header_map_basic_auth", in: "map[Accept:[application/json] Authorization:[Basic dXNlcjpzZWNyZXRwYXNz] Content-Type:[application/json]]", forbid: "dXNlcjpzZWNyZXRwYXNz", want: "Authorization:[<AUTH_REDACTED>] Content-Type:[application/json]"},
		{name: "go_header_map_short_bearer", in: "map[Authorization:[Bearer tok123] Host:[api.example.com]]", forbid: "tok123", want: "Authorization:[<AUTH_REDACTED>] Host:[api.example.com]"},
		{name: "go_header_map_cookie_and_apikey", in: "map[Cookie:[sid=SECRET_SID_123] X-Api-Key:[API_KEY_SECRET_456] User-Agent:[go-resty]]", forbid: "SECRET_SID_123", want: "Cookie:[<COOKIE_REDACTED>] X-Api-Key:[<REDACTED>] User-Agent:[go-resty]"},
		{name: "escaped_json_basic_auth", in: `{\"Authorization\":\"Basic dXNlcjpzZWNyZXQ=\",\"password\":\"MySecret99\"}`, forbid: "dXNlcjpzZWNyZXQ=", want: `{\"Authorization\":\"<AUTH_REDACTED>\",\"password\":\"<REDACTED>\"}`},
		{name: "safe_words_not_redacted", in: "compass: north, bypass=true", forbid: "<REDACTED>", want: "compass: north, bypass=true"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := Text(tc.in)
			if strings.Contains(out, tc.forbid) {
				t.Fatalf("redacted output still contains secret %q: %s", tc.forbid, out)
			}
			if !strings.Contains(out, tc.want) {
				t.Fatalf("expected %q in output, got %s", tc.want, out)
			}
		})
	}
}

func TestJSONPreservesValidEscaping(t *testing.T) {
	payload := struct {
		Event    string `json:"event"`
		Password string `json:"password"`
		Safe     string `json:"error_message"`
	}{
		Event:    `{"level":"info","message":"request with auth_u: svc and auth_p: TopSecret99!","next":"ok"}`,
		Password: `my\"secret\pass`,
		Safe:     "Error payment: Invalid Transaction Type",
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	out := JSON(raw)
	if !json.Valid(out) {
		t.Fatalf("expected valid JSON after redaction, got:\n%s", string(out))
	}
	if strings.Contains(string(out), "TopSecret99!") || strings.Contains(string(out), "secret") {
		t.Fatalf("secret leaked in redacted JSON:\n%s", string(out))
	}
	var decoded map[string]string
	if err := json.Unmarshal(out, &decoded); err != nil {
		t.Fatalf("failed to unmarshal redacted JSON: %v", err)
	}
	if decoded["password"] != "<REDACTED>" || !strings.Contains(decoded["event"], "auth_p: <REDACTED>") || decoded["error_message"] != payload.Safe {
		t.Fatalf("unexpected decoded JSON: %+v", decoded)
	}
}

func TestJSONAndAnyRedactSensitiveArrays(t *testing.T) {
	raw := []byte(`{"headers":{"Authorization":["Basic dXNlcjpzZWNyZXQ=","Bearer tok_secret_99"],"X-Api-Key":["KEY_ALPHA","KEY_BETA"],"Accept":["application/json"]},"ok":"visible"}`)
	out := JSON(raw)
	if !json.Valid(out) {
		t.Fatalf("invalid JSON after array redaction: %s", string(out))
	}
	s := string(out)
	for _, secret := range []string{"dXNlcjpzZWNyZXQ=", "tok_secret_99", "KEY_ALPHA", "KEY_BETA"} {
		if strings.Contains(s, secret) {
			t.Fatalf("secret %q leaked in redacted JSON: %s", secret, s)
		}
	}
	if !strings.Contains(s, `"application/json"`) || !strings.Contains(s, `"visible"`) {
		t.Fatalf("safe values unexpectedly modified: %s", s)
	}

	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	redactedAny := Any(parsed)
	anyBytes, _ := json.Marshal(redactedAny)
	as := string(anyBytes)
	for _, secret := range []string{"dXNlcjpzZWNyZXQ=", "tok_secret_99", "KEY_ALPHA", "KEY_BETA"} {
		if strings.Contains(as, secret) {
			t.Fatalf("secret %q leaked in redact.Any: %s", secret, as)
		}
	}
	if !strings.Contains(as, `"application/json"`) || !strings.Contains(as, `"visible"`) {
		t.Fatalf("safe values unexpectedly modified in redact.Any: %s", as)
	}
}
