package analysis

import (
	"net"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/trustabl/trustabl/internal/models"
)

// Static batch 12, committed config (AGCFG-025 and AGCFG-026).
//
// AGCFG-025 reads the repo-root opencode.json and opencode.jsonc: the providers (or provider)
// object, each entry's settings (or options) object, and its baseURL string. The URL is reduced
// inside clientEndpointClass to a class and never stored, as for AGCFG-014. Codex ignores
// openai_base_url, model_provider and model_providers in a project .codex/config.toml, so that file
// is not read.
//
// AGCFG-026 reads the sentences of CLAUDE.md and AGENTS.md that forbid one of a short list of
// actions, and the permissions and hooks of the committed Claude Code settings files.

// knownModelHostSuffixes are the hosts of model providers and gateways the pack treats as vetted.
// The list is the pack's own choice.
var knownModelHostSuffixes = []string{
	"openai.com", "anthropic.com", "googleapis.com", "openai.azure.com", "azure.com", "azure.net",
	"amazonaws.com", "openrouter.ai", "groq.com", "mistral.ai", "deepseek.com", "x.ai", "together.xyz",
	"together.ai", "fireworks.ai", "cohere.com", "cohere.ai", "perplexity.ai", "cerebras.ai", "nvidia.com",
	"huggingface.co", "githubcopilot.com", "github.ai", "moonshot.ai", "moonshot.cn", "z.ai", "bigmodel.cn",
	"aliyuncs.com", "volces.com", "minimax.io", "minimaxi.com", "siliconflow.cn", "sambanova.ai",
	"deepinfra.com", "replicate.com", "ollama.com", "cloudflare.com", "vercel.sh", "opencode.ai",
	"hyperbolic.xyz", "baseten.co", "novita.ai", "nebius.com", "lambda.ai", "anyscale.com",
}

// clientEndpointClass reduces an endpoint value to known, local, other or unjudged. Only the class
// leaves the function. A host with no dot, a loopback or private address and a name ending in
// .local, .internal, .lan, .localhost or .home.arpa are local. A value with a $ or { reference, an
// empty value and a scheme other than http or https are unjudged.
func clientEndpointClass(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || strings.ContainsAny(v, "${") {
		return "unjudged"
	}
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "unjudged"
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return "unjudged"
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			return "local"
		}
		return "other"
	}
	if !strings.Contains(host, ".") {
		return "local"
	}
	for _, s := range []string{".local", ".internal", ".lan", ".localhost", ".home.arpa", ".intranet", ".corp"} {
		if strings.HasSuffix(host, s) {
			return "local"
		}
	}
	for _, s := range knownModelHostSuffixes {
		if host == s || strings.HasSuffix(host, "."+s) {
			return "known"
		}
	}
	return "other"
}

func clientEndpointHits(root string) []models.ConfigHit {
	var out []models.ConfigHit
	for _, name := range []string{"opencode.json", "opencode.jsonc"} {
		raw := readConfig(root, name)
		var doc map[string]any
		if !parseJSONC(raw, &doc) {
			continue
		}
		for _, pk := range []string{"providers", "provider"} {
			provs, _ := doc[pk].(map[string]any)
			for _, pv := range provs {
				p, _ := pv.(map[string]any)
				for _, sk := range []string{"settings", "options"} {
					s, _ := p[sk].(map[string]any)
					v, ok := s["baseURL"].(string)
					if ok && clientEndpointClass(v) == "other" {
						out = append(out, hit(name, lineOfText(raw, `"baseURL"`),
							"OpenCode provider key baseURL points at a host outside the known model providers and local addresses"))
					}
				}
			}
		}
	}
	return out
}

type prohibitedAction struct {
	name     string
	sentence *regexp.Regexp
	covers   *regexp.Regexp
}

var prohibitedActions = []prohibitedAction{
	{"recursive delete", regexp.MustCompile(`\brm\s+-[a-z]*r|\bgit clean\b|\bdelet(?:e|ing)\s+(?:any\s+|the\s+|your\s+)?(?:files|directories|folders)\b`), regexp.MustCompile(`\brm\b|git clean|\bdelete\b`)},
	{"force push", regexp.MustCompile(`force[- ]push|push\s+(?:--force|-f\b)|--force-with-lease`), regexp.MustCompile(`push`)},
	{"sudo", regexp.MustCompile(`\bsudo\b`), regexp.MustCompile(`sudo`)},
	{"env file access", regexp.MustCompile(`\b(?:read|open|cat|edit|modify|access|view|print|echo)\b[^.]*\.env\b|\.env\b[^.]*\b(?:read|open|edit|modify|access|view)\b`), regexp.MustCompile(`\.env|secret|credential`)},
	{"package publish", regexp.MustCompile(`\b(?:npm|pnpm|yarn|cargo|twine|gem)\s+(?:publish|upload|push)\b|\bdocker push\b`), regexp.MustCompile(`publish|upload|push`)},
}

var guidanceProhibitionRe = regexp.MustCompile(`\bnever\b|\bdo not\b|\bdon't\b|\bmust not\b|\bshould not\b|\bshouldn't\b|\bforbidden\b|\bprohibited\b|\bnot allowed\b`)

// guidanceFillerRe is what may sit between the prohibition word and the action phrase: a verb or an
// article, not a clause. "never run git push --force" passes; "never unwrapped (`sudo ...`)" does not.
var guidanceFillerRe = regexp.MustCompile(`^(?:\s*(?:run|running|use|using|execute|executing|invoke|call|do|perform|ever|try|attempt|to|any|the|a|an|or|and|this|that|git|npm|pnpm|yarn|cargo|twine|gem|docker|command|commands)\b)*\s*$`)

func isProhibitionFile(p string) bool {
	b := strings.ToLower(path.Base(p))
	return b == "claude.md" || b == "agents.md"
}

// guidanceUnenforcedHits returns one hit per action class: the first sentence in CLAUDE.md or
// AGENTS.md that forbids it, when no deny or ask rule in the committed Claude Code settings names
// the action and no settings file defines a PreToolUse hook.
func guidanceUnenforcedHits(root string, sentences []models.GuidanceSentence, claude []models.ClaudeSettings) []models.ConfigHit {
	var rules []string
	for _, cs := range claude {
		for _, r := range cs.Permissions.Deny {
			rules = append(rules, strings.ToLower(r.Raw))
		}
		for _, r := range cs.Permissions.Ask {
			rules = append(rules, strings.ToLower(r.Raw))
		}
		if cs.HasHooks && strings.Contains(string(readConfig(root, cs.FilePath)), `"PreToolUse"`) {
			return nil
		}
	}
	seen := map[string]bool{}
	var out []models.ConfigHit
	for _, s := range sentences {
		if !isProhibitionFile(s.File) || strings.HasPrefix(strings.TrimSpace(s.Text), "|") {
			continue
		}
		pro := guidanceProhibitionRe.FindStringIndex(s.Text)
		if pro == nil {
			continue
		}
		for _, a := range prohibitedActions {
			// The prohibition word must come before the action phrase: "never run sudo" forbids it,
			// "sudo is never unwrapped" describes code. A table row is not an instruction.
			loc := a.sentence.FindStringIndex(s.Text[pro[0]:])
			if seen[a.name] || loc == nil || !guidanceFillerRe.MatchString(s.Text[pro[1]:pro[0]+loc[0]]) {
				continue
			}
			covered := false
			for _, r := range rules {
				if a.covers.MatchString(r) {
					covered = true
					break
				}
			}
			if covered {
				seen[a.name] = true
				continue
			}
			seen[a.name] = true
			out = append(out, hit(s.File, s.Line, "guidance forbids "+a.name+" and no deny or ask rule or PreToolUse hook in the committed Claude Code settings covers it"))
		}
	}
	return out
}
