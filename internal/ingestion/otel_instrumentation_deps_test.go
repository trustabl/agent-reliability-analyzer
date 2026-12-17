package ingestion

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestDetectOtelInstrumentationDeps(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"pyproject", map[string]string{"pyproject.toml": "[project]\ndependencies = [\"agent-reliability-otel-instrumentation>=0.1\"]\n"}, []string{"pyproject.toml"}},
		{"requirements.txt", map[string]string{"requirements.txt": "Agent_Reliability_OTel_Instrumentation==0.1.0\n"}, []string{"requirements.txt"}},
		{"requirements glob", map[string]string{"requirements-dev.txt": "agent-reliability-otel-instrumentation\n"}, []string{"requirements-dev.txt"}},
		{"poetry.lock", map[string]string{"poetry.lock": "[[package]]\nname = \"agent-reliability-otel-instrumentation\"\n"}, []string{"poetry.lock"}},
		{"uv.lock", map[string]string{"uv.lock": "[[package]]\nname = \"agent-reliability-otel-instrumentation\"\n"}, []string{"uv.lock"}},
		{"Pipfile", map[string]string{"Pipfile": "[packages]\nagent-reliability-otel-instrumentation = \"*\"\n"}, []string{"Pipfile"}},
		{"Pipfile.lock", map[string]string{"Pipfile.lock": `{"default": {"agent-reliability-otel-instrumentation": {}}}`}, []string{"Pipfile.lock"}},
		{"underscore spelling", map[string]string{"pyproject.toml": "agent_reliability_otel_instrumentation\n"}, []string{"pyproject.toml"}},
		{"sorted, once each", map[string]string{
			"uv.lock":          "agent-reliability-otel-instrumentation agent_reliability_otel_instrumentation\n",
			"pyproject.toml":   "agent-reliability-otel-instrumentation\n",
			"requirements.txt": "agent-reliability-otel-instrumentation\n",
		}, []string{"pyproject.toml", "requirements.txt", "uv.lock"}},
		// The labels package is a different dependency: it must not read as the
		// instrumentation package, or the framework gate would be bypassed.
		{"labels package only", map[string]string{"pyproject.toml": "agent-reliability-otel-labels\n", "poetry.lock": "agent-reliability-otel-labels\n"}, nil},
		{"nothing", map[string]string{"pyproject.toml": "opentelemetry-sdk\n"}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, body := range tc.files {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got := detectOtelInstrumentationDeps(dir)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
			// The labels needle must not see the new package.
			if len(tc.want) > 0 && len(detectOtelLabelsDeps(dir)) != 0 {
				t.Errorf("detectOtelLabelsDeps must not match the instrumentation package: %v", detectOtelLabelsDeps(dir))
			}
		})
	}
}
