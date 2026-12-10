package analysis

import (
	"bytes"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Static batch 12, skill files (CSKILL-096): a skill file that is not valid UTF-8, or text that tells
// the agent to read a file in a charset other than UTF-8 and to drop or replace what it cannot
// decode. The paper behind the rule (arXiv 2612.10582) builds its example from a SKILL.md that tells
// the agent to read an asset with encoding gbk and errors ignore.

var (
	charsetNames = `(?:gbk|gb2312|gb18030|big5|shift[_-]?jis|euc[_-](?:jp|kr)|cp9\d\d|utf[_-]?16(?:[_-]?[bl]e)?|utf[_-]?32)`
	lossyErrors  = `errors\s*=\s*["'](?:ignore|replace)["']`
	// lossyDecodeRe matches one line that names a non-UTF-8 charset and a lossy error policy, in
	// either order, inside a call.
	lossyDecodeRe = regexp.MustCompile(`(?i)` + charsetNames + `["'][^\n]*` + lossyErrors + `|` + lossyErrors + `[^\n]*["']` + charsetNames + `["']`)
	// nonTextExts are bundled file extensions that hold binary data by design; they are not read.
	nonTextExts = map[string]bool{
		".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".ico": true, ".bmp": true,
		".pdf": true, ".zip": true, ".gz": true, ".tgz": true, ".bz2": true, ".xz": true, ".7z": true,
		".ttf": true, ".otf": true, ".woff": true, ".woff2": true, ".mp3": true, ".mp4": true, ".mov": true,
		".wav": true, ".ogg": true, ".docx": true, ".xlsx": true, ".pptx": true, ".pkl": true, ".pickle": true,
		".npy": true, ".npz": true, ".parquet": true, ".sqlite": true, ".db": true, ".jar": true, ".whl": true,
		".tar": true, ".ai": true, ".psd": true, ".heic": true, ".avif": true, ".tif": true, ".tiff": true,
	}
)

// textLooksBinary reports whether the head of a file holds a NUL byte.
func textLooksBinary(head []byte) bool {
	if len(head) > 8192 {
		head = head[:8192]
	}
	return bytes.IndexByte(head, 0) >= 0
}

// charsetHazard reports whether content is not valid UTF-8 or holds a lossy-decode instruction in a
// non-UTF-8 charset. A read that stopped at the size cap may end inside a rune: up to three trailing
// bytes are dropped before the test.
func charsetHazard(content []byte, truncated bool) bool {
	c := content
	if truncated {
		for i := 0; i < 3 && len(c) > 0 && !utf8.Valid(c); i++ {
			c = c[:len(c)-1]
		}
	}
	if !utf8.Valid(c) {
		return true
	}
	return lossyDecodeRe.Match(c)
}

// bundledCharsetHazard applies charsetHazard to a bundled file the walk already read.
func bundledCharsetHazard(name string, content []byte) bool {
	if nonTextExts[strings.ToLower(filepath.Ext(name))] || textLooksBinary(content) {
		return false
	}
	return charsetHazard(content, int64(len(content)) >= maxBundledScriptScanBytes)
}
