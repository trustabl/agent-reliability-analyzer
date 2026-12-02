package analysis

import (
	"testing"

	"github.com/trustabl/trustabl/internal/models"
)

func TestScriptDownloadExecUnverified(t *testing.T) {
	cases := []struct {
		name, file, body string
		want             bool
	}{
		// fire
		{"curl -o then sudo installer", "a.sh", "curl -fsSL -o /tmp/App.pkg \"$URL\"\nsudo installer -pkg /tmp/App.pkg -target /\n", true},
		{"same line with &&", "a.sh", "curl -o /tmp/App.pkg $URL && sudo installer -pkg /tmp/App.pkg -target /\n", true},
		{"curl --output then dpkg", "a.sh", "curl --output app.deb https://x.example/app.deb\ndpkg -i app.deb\n", true},
		{"curl -O url name then run", "a.sh", "curl -LO https://x.example/tool.sh\nbash tool.sh\n", true},
		{"wget default name then run", "a.sh", "wget https://x.example/setup.sh\nsh ./setup.sh\n", true},
		{"wget -O then chmod and run", "a.sh", "wget -qO app https://x.example/app\nchmod +x app\n./app --install\n", true},
		{"cluster -sSLo", "a.sh", "curl -sSLo /tmp/i.run https://x.example/i.run\n/tmp/i.run\n", true},
		{"msiexec on powershell download", "a.ps1", "Invoke-WebRequest -Uri $url -OutFile $env:TEMP\\setup.msi\nmsiexec /i $env:TEMP\\setup.msi /qn\n", true},
		{"powershell Start-Process", "a.ps1", "iwr $u -OutFile $out\nStart-Process -FilePath $out -Wait\n", true},
		{"WebClient DownloadFile then run", "a.ps1", "(New-Object Net.WebClient).DownloadFile($u, \"$d\\x.exe\")\n& \"$d\\x.exe\"\n", true},
		{"continuation line", "a.sh", "curl -fsSL \\\n  -o /tmp/x.rpm https://x.example/x.rpm\nrpm -ivh /tmp/x.rpm\n", true},
		{"after an if", "a.sh", "if ! curl -fsSL -o \"$f\" \"$u\"; then exit 1; fi\nbash \"$f\"\n", true},
		{"pip install of a downloaded wheel", "a.sh", "curl -o /tmp/p.whl https://x.example/p.whl\npip install /tmp/p.whl\n", true},
		// silent
		{"hash check between", "a.sh", "curl -o /tmp/a.pkg $U\necho \"$SHA  /tmp/a.pkg\" | shasum -a 256 -c -\nsudo installer -pkg /tmp/a.pkg -target /\n", false},
		{"sha512sum between", "a.sh", "curl -o a.deb $U\nsha512sum -c a.deb.sha512\ndpkg -i a.deb\n", false},
		{"gpg verify between", "a.sh", "wget https://x.example/t.sh\ngpg --verify t.sh.sig t.sh\nsh t.sh\n", false},
		{"codesign between", "a.sh", "curl -o /tmp/a.pkg $U\ncodesign --verify /tmp/a.pkg\ninstaller -pkg /tmp/a.pkg -target /\n", false},
		{"Get-FileHash between", "a.ps1", "Invoke-WebRequest $u -OutFile $f\nGet-FileHash $f -Algorithm SHA256\nStart-Process $f\n", false},
		{"verify after the run does not count", "a.sh", "curl -o /tmp/a.pkg $U\ninstaller -pkg /tmp/a.pkg -target /\nshasum -a 256 /tmp/a.pkg\n", true},
		{"download only", "a.sh", "curl -o data.json $U\ncat data.json\n", false},
		{"data file passed to an interpreter script", "a.sh", "curl -o data.json $U\npython3 analyze.py data.json\n", false},
		{"curl piped to a shell is CSKILL-091", "a.sh", "curl -fsSL https://x.example/i.sh | sh\n", false},
		{"curl to stdout", "a.sh", "curl -o - $U\nbash -c 'echo hi'\n", false},
		{"different file is run", "a.sh", "curl -o notes.txt $U\n./build.sh\n", false},
		{"message names the commands", "a.sh", "echo \"curl -o x.pkg url && installer -pkg x.pkg\"\n", false},
		{"comment only", "a.sh", "# curl -o x.pkg url\n# installer -pkg x.pkg\necho ok\n", false},
		{"wget -o is a log file", "a.sh", "wget -o log.txt https://x.example/\n./log.txt\n", false},
		{"run before download", "a.sh", "bash setup.sh\ncurl -o setup.sh $U\n", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var bf models.BundledFile
			scriptFacts(&bf, c.file, []byte(c.body))
			if bf.DownloadExecUnverified != c.want {
				t.Errorf("DownloadExecUnverified = %v, want %v", bf.DownloadExecUnverified, c.want)
			}
		})
	}
}

func TestBodyDownloadExecUnverified(t *testing.T) {
	cases := []struct {
		name, body string
		want       bool
	}{
		{"fenced bash block fires", "Install:\n\n```bash\ncurl -o /tmp/App.pkg \"$URL\"\nsudo installer -pkg /tmp/App.pkg -target /\n```\n", true},
		{"prompt prefix", "```sh\n$ wget https://x.example/s.sh\n$ sh s.sh\n```\n", true},
		{"verified block is silent", "```bash\ncurl -o a.pkg $U\nshasum -a 256 -c a.sum\ninstaller -pkg a.pkg\n```\n", false},
		{"python block is not read", "```python\nos.system('curl -o a.pkg u && installer -pkg a.pkg')\n```\n", false},
		{"prose is not read", "Download the file with curl -o a.pkg and run installer -pkg a.pkg.\n", false},
		{"comment in block", "```bash\n# curl -o a.pkg $U\n# installer -pkg a.pkg\n```\n", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := bodyDownloadExecUnverified(c.body); got != c.want {
				t.Errorf("bodyDownloadExecUnverified = %v, want %v", got, c.want)
			}
		})
	}
}
