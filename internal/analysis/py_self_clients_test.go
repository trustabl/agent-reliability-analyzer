package analysis

import (
	"testing"

	sitter "github.com/smacker/go-tree-sitter"

	"github.com/trustabl/trustabl/internal/analysis/astutil"
)

// selfMethod parses src and returns the function_definition named name that is
// declared last in the file with that name (class methods and plain functions).
func selfMethod(t *testing.T, src, name string) (*sitter.Node, []byte) {
	t.Helper()
	b := []byte(src)
	tree, err := astutil.Parse(b)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	var out *sitter.Node
	astutil.Walk(tree.RootNode(), func(n *sitter.Node) bool {
		if n.Type() == "function_definition" && astutil.FunctionName(n, b) == name {
			out = n
		}
		return true
	})
	if out == nil {
		t.Fatalf("no function %q", name)
	}
	return out, b
}

func TestResolveSelfClients_Constructors(t *testing.T) {
	cases := []struct {
		ctor, module string
	}{
		{"httpx.Client(base_url='https://a.example')", "httpx"},
		{"httpx.AsyncClient(base_url='https://a.example')", "httpx"},
		{"requests.Session()", "requests"},
		{"requests.session()", "requests"},
		{"aiohttp.ClientSession()", "aiohttp.ClientSession"},
	}
	for _, c := range cases {
		for _, def := range []string{"def run(self, p):\n        return self.c.get(p)", "async def run(self, p):\n        return await self.c.get(p)"} {
			src := "class T:\n    def __init__(self):\n        self.c = " + c.ctor + "\n\n    " + def + "\n"
			fn, b := selfMethod(t, src, "run")
			got := ResolveSelfClients(fn, b)
			if got["self.c"].Module != c.module {
				t.Errorf("%s / %q: got %v, want module %q", c.ctor, def[:9], got, c.module)
			}
			// ResolveClientAliases carries it, and the call canonicalizes.
			al := ResolveClientAliases(fn, b)
			if al["self.c"] != c.module {
				t.Errorf("alias map lacks self.c: %v", al)
			}
			var canon string
			astutil.Walk(fn, func(n *sitter.Node) bool {
				if n.Type() == "call" {
					if cn, ok := IsHTTPCallNode(n, b, al); ok {
						canon = cn
					}
				}
				return true
			})
			if canon != c.module+".get" {
				t.Errorf("canonical callee = %q, want %q", canon, c.module+".get")
			}
		}
	}
}

func TestResolveSelfClients_NoFact(t *testing.T) {
	cases := []struct{ name, src string }{
		{"reassigned in another method", `
class T:
    def __init__(self):
        self.c = httpx.Client()
    def reset(self):
        self.c = httpx.Client(timeout=1)
    def run(self, p):
        return self.c.get(p)
`},
		{"assigned twice in __init__", `
class T:
    def __init__(self):
        self.c = httpx.Client()
        self.c = httpx.Client(timeout=1)
    def run(self, p):
        return self.c.get(p)
`},
		{"assigned inside if", `
class T:
    def __init__(self, ok):
        if ok:
            self.c = httpx.Client()
    def run(self, p):
        return self.c.get(p)
`},
		{"assigned inside try", `
class T:
    def __init__(self):
        try:
            self.c = httpx.Client()
        except Exception:
            pass
    def run(self, p):
        return self.c.get(p)
`},
		{"set outside __init__ only", `
class T:
    def __init__(self):
        pass
    def setup(self):
        self.c = httpx.Client()
    def run(self, p):
        return self.c.get(p)
`},
		{"augmented / tuple / for targets", `
class T:
    def __init__(self):
        self.c = httpx.Client()
    def a(self):
        self.c, other = other, self.c
    def run(self, p):
        return self.c.get(p)
`},
		{"with-as rebinding", `
class T:
    def __init__(self):
        self.c = httpx.Client()
    def a(self):
        with open_thing() as self.c:
            pass
    def run(self, p):
        return self.c.get(p)
`},
		{"setattr in class", `
class T:
    def __init__(self):
        self.c = httpx.Client()
    def a(self, n, v):
        setattr(self, n, v)
    def run(self, p):
        return self.c.get(p)
`},
		{"del in class", `
class T:
    def __init__(self):
        self.c = httpx.Client()
    def a(self):
        del self.c
    def run(self, p):
        return self.c.get(p)
`},
		{"not a known constructor", `
class T:
    def __init__(self):
        self.c = make_client()
    def run(self, p):
        return self.c.get(p)
`},
		{"aliased import is out of scope", `
from httpx import Client as C
class T:
    def __init__(self):
        self.c = C()
    def run(self, p):
        return self.c.get(p)
`},
		{"client from another file", `
from helpers import shared_client
class T:
    def __init__(self):
        self.c = shared_client
    def run(self, p):
        return self.c.get(p)
`},
		{"other class owns the attribute", `
class A:
    def __init__(self):
        self.c = httpx.Client()
class B:
    def __init__(self):
        pass
    def run(self, p):
        return self.c.get(p)
`},
		{"inherited, not resolved", `
class A:
    def __init__(self):
        self.c = httpx.Client()
class B(A):
    def run(self, p):
        return self.c.get(p)
`},
		{"two __init__", `
class T:
    def __init__(self):
        self.c = httpx.Client()
    def __init__(self, x):
        self.c = httpx.Client()
    def run(self, p):
        return self.c.get(p)
`},
		{"static method, no self", `
class T:
    def __init__(self):
        self.c = httpx.Client()
    @staticmethod
    def run(p):
        return self.c.get(p)
`},
		{"module-level function", `
def run(self, p):
    return self.c.get(p)
`},
		{"local rebinding of self is not special", `
class T:
    def __init__(self):
        self.c = httpx.Client()
    def run(self, p):
        for self.c in many():
            pass
        return self.c.get(p)
`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fn, b := selfMethod(t, c.src, "run")
			if got := ResolveSelfClients(fn, b); len(got) != 0 {
				t.Errorf("expected no fact, got %v", got)
			}
			if al := ResolveClientAliases(fn, b); al["self.c"] != "" {
				t.Errorf("alias map must not carry self.c: %v", al)
			}
		})
	}
}

func TestResolveSelfClients_OnlyVerbsAreHTTPCalls(t *testing.T) {
	src := `
class T:
    def __init__(self):
        self.c = httpx.Client()
    def run(self, name, url):
        self.c.set_cookie(name)
        self.c.build_request("GET", url)
        return self.c.get(url)
`
	fn, b := selfMethod(t, src, "run")
	al := ResolveClientAliases(fn, b)
	var got []string
	astutil.Walk(fn, func(n *sitter.Node) bool {
		if n.Type() == "call" {
			if c, ok := IsHTTPCallNode(n, b, al); ok {
				got = append(got, c)
			}
		}
		return true
	})
	if len(got) != 1 || got[0] != "httpx.get" {
		t.Errorf("got %v, want only httpx.get", got)
	}
}

func TestResolveSelfClients_TimeoutBounded(t *testing.T) {
	cases := []struct {
		ctor string
		want bool
	}{
		{"httpx.Client()", false},
		{"httpx.Client(timeout=10)", true},
		{"httpx.Client(timeout=httpx.Timeout(5.0))", true},
		{"httpx.Client(timeout=None)", false},
		{"httpx.Client(**opts)", true},
		{"aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=5))", true},
		{"requests.Session()", false},
	}
	for _, c := range cases {
		src := "class T:\n    def __init__(self, opts=None):\n        self.c = " + c.ctor + "\n    def run(self, p):\n        return self.c.get(p)\n"
		fn, b := selfMethod(t, src, "run")
		got, ok := ResolveSelfClients(fn, b)["self.c"]
		if !ok {
			t.Fatalf("%s: not resolved", c.ctor)
		}
		if got.TimeoutBounded != c.want {
			t.Errorf("%s: TimeoutBounded = %v, want %v", c.ctor, got.TimeoutBounded, c.want)
		}
	}
}

func TestCredHeaderRedirect_SelfClient(t *testing.T) {
	cases := []struct {
		name, init, call string
		want             bool
	}{
		{"requests ctor-less session, header set in __init__",
			"self.s = requests.Session()\n        self.s.headers.update({'X-API-Key': key})", "self.s.get(url)", true},
		{"httpx header, follow on",
			"self.s = httpx.Client(headers={'X-API-Key': key}, follow_redirects=True)", "self.s.get(url)", true},
		{"httpx header, follow default off",
			"self.s = httpx.Client(headers={'X-API-Key': key})", "self.s.get(url)", false},
		{"no credential header",
			"self.s = requests.Session()", "self.s.get(url)", false},
		{"fixed host",
			"self.s = requests.Session()\n        self.s.headers.update({'X-API-Key': key})", "self.s.get('https://api.example.com/v1')", false},
		{"redirects off on the call",
			"self.s = requests.Session()\n        self.s.headers.update({'X-API-Key': key})", "self.s.get(url, allow_redirects=False)", false},
		{"reassigned elsewhere: no fact",
			"self.s = requests.Session()\n        self.s.headers.update({'X-API-Key': key})\n    def reset(self):\n        self.s = requests.Session()", "self.s.get(url)", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			src := "import requests, httpx\n\nclass T:\n    def __init__(self, key):\n        " + c.init +
				"\n\n    def run(self, url):\n        return " + c.call + "\n"
			fn, b := selfMethod(t, src, "run")
			if got := ToolCredHeaderFollowsRedirectsPy(fn, b); got != c.want {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}
