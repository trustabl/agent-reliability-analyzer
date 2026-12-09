package analysis

import "testing"

func TestLiteralCredential(t *testing.T) {
	yes := []string{"Bearer a8f3k2m9q7x1v5b4", "sk_live_51Hxxabcdefghij", "k9d82hf72nd8s0a1b3c4", "Basic dXNlcjpwYXNzd29yZA==", "token abcdef123456"}
	no := []string{
		"", "Bearer ", "Bearer ${TOKEN}", "${env:KEY}", "$API_KEY", "%API_KEY%", "{{ key }}", "<your key>",
		"Bearer your-token-here", "xxxxxxxxxxxx", "changeme-please", "Bearer example1234567", "short", "MY_API_TOKEN",
		"********", "aaaaaaaaaa", "env:TOKEN", "Bearer token required here", "dummy-key-12345", "process.env.KEY", "Bearer not-a-real-key", "invalid-token-123",
	}
	for _, s := range yes {
		if !literalCredential(s) {
			t.Errorf("%q should be a literal credential", s)
		}
	}
	for _, s := range no {
		if literalCredential(s) {
			t.Errorf("%q should not be a literal credential", s)
		}
	}
}

func TestClassifyMCPHeaders(t *testing.T) {
	remote := mcpServer{URL: "https://h.example.test", Headers: map[string]any{"Authorization": "Bearer abcdefgh12345", "Accept": "application/json"}}
	if got := classifyMCPHeaders(remote); len(got) != 1 {
		t.Errorf("remote literal: got %v", got)
	}
	stdio := mcpServer{Command: "node", Headers: map[string]any{"Authorization": "Bearer abcdefgh12345"}}
	if got := classifyMCPHeaders(stdio); len(got) != 0 {
		t.Errorf("stdio entry should not be judged: %v", got)
	}
	ref := mcpServer{HTTPURL: "https://h.example.test", Headers: map[string]any{"X-API-Key": "${KEY}"}}
	if got := classifyMCPHeaders(ref); len(got) != 0 {
		t.Errorf("variable reference should be silent: %v", got)
	}
	codex := mcpServer{URL: "https://h.example.test", HTTPHeaders: map[string]any{"x-api-key": "abcdefgh12345"}}
	if got := classifyMCPHeaders(codex); len(got) != 1 {
		t.Errorf("codex http_headers: got %v", got)
	}
}
