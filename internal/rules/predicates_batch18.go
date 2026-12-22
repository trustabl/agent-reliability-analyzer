package rules

import (
	"regexp"

	"github.com/trustabl/trustabl/internal/models"
)

// argPlaceholderRe matches the positional argument placeholders Claude Code substitutes into a skill or
// command: $ARGUMENTS (with or without an [n] index) and $0 to $9.
var argPlaceholderRe = regexp.MustCompile(`\$ARGUMENTS|\$[0-9]`)

// usesArgPlaceholder reports whether a dynamic-context command holds a placeholder that Claude Code
// replaces with argument text before the shell runs. It follows the substitution rules of the skills
// page and changelog: a single backslash directly before the token keeps it literal, $N is one digit (so
// $20 stays as written), and a $N written after a capital (ID$1) stays as written. Named arguments from
// the arguments frontmatter list are not read.
func usesArgPlaceholder(cmd string) bool {
	for _, loc := range argPlaceholderRe.FindAllStringIndex(cmd, -1) {
		start, end := loc[0], loc[1]
		slashes := 0
		for i := start - 1; i >= 0 && cmd[i] == '\\'; i-- {
			slashes++
		}
		if slashes == 1 {
			continue
		}
		digit := cmd[start+1] >= '0' && cmd[start+1] <= '9'
		if digit {
			if end < len(cmd) && cmd[end] >= '0' && cmd[end] <= '9' {
				continue
			}
			if start > 0 && cmd[start-1] >= 'A' && cmd[start-1] <= 'Z' {
				continue
			}
		} else if end < len(cmd) && isIdentByte(cmd[end]) {
			continue // a shell variable such as $ARGUMENTS_FILE
		}
		return true
	}
	return false
}

func isIdentByte(b byte) bool {
	return b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

func anyUsesArgPlaceholder(cmds []string) bool {
	for _, c := range cmds {
		if usesArgPlaceholder(c) {
			return true
		}
	}
	return false
}

// PredSkillDynamicExecUsesArguments reports whether a dynamic-context command of the skill holds an
// argument placeholder. A placeholder in the prose does not count.
func PredSkillDynamicExecUsesArguments(s models.SkillDef) bool {
	return anyUsesArgPlaceholder(s.DynamicExecCommands)
}

// PredSlashCommandDynamicExecUsesArguments is the slash-command form of the same test.
func PredSlashCommandDynamicExecUsesArguments(c models.SlashCommandDef) bool {
	return anyUsesArgPlaceholder(c.DynamicExecCommands)
}
