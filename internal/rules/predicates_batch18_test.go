package rules_test

import (
	"testing"

	"github.com/trustabl/trustabl/internal/models"
	"github.com/trustabl/trustabl/internal/rules"
)

func TestPredDynamicExecUsesArguments(t *testing.T) {
	cases := []struct {
		cmd  string
		want bool
	}{
		{"git log --grep=$ARGUMENTS", true},
		{`git log --grep="$ARGUMENTS"`, true},
		{"gh issue view $ARGUMENTS[0]", true},
		{"git show $0", true},
		{"git diff $1 $2", true},
		{`echo \\$1`, true}, // a doubled backslash does not escape
		{"awk '{print $2}'", true},
		{`awk '{print \$2}'`, false},
		{`echo \$ARGUMENTS`, false},
		{"echo costs $20", false},
		{"echo ID$1", false},
		{"cat $ARGUMENTS_FILE", false},
		{"echo ${1} $@ $# $HOME ${CLAUDE_SKILL_DIR}", false},
		{"git status", false},
	}
	for _, c := range cases {
		cmds := []string{c.cmd}
		if got := rules.PredSkillDynamicExecUsesArguments(models.SkillDef{DynamicExecCommands: cmds}); got != c.want {
			t.Errorf("skill %q: got %v, want %v", c.cmd, got, c.want)
		}
		if got := rules.PredSlashCommandDynamicExecUsesArguments(models.SlashCommandDef{DynamicExecCommands: cmds}); got != c.want {
			t.Errorf("command %q: got %v, want %v", c.cmd, got, c.want)
		}
	}
	// A placeholder in the prose of a skill that also has an exec line does not count.
	s := models.SkillDef{DynamicExecCommands: []string{"git status"}, HasDynamicArgs: true}
	if rules.PredSkillDynamicExecUsesArguments(s) {
		t.Error("a placeholder outside the exec command matched")
	}
}
