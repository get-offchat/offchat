package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestShellJoin(t *testing.T) {
	for argv, want := range map[string]string{
		"gh|auth|login":             "gh auth login",
		"python3|-c|print('x')":     `python3 -c 'print('"'"'x'"'"')'`,
		"a b|c":                     "'a b' c",
		"echo|$HOME":                "echo '$HOME'",
		"x|":                        "x ''",
		"curl|-u|me:pw@example.com": "curl -u me:pw@example.com",
	} {
		if got := shellJoin(strings.Split(argv, "|")); got != want {
			t.Errorf("shellJoin(%q) = %s, want %s", argv, got, want)
		}
	}
}

func TestCleanPrompt(t *testing.T) {
	for in, want := range map[string]string{
		"[sudo] password for me: ": "[sudo] password for me:",
		"Are you sure?\n(yes/no) ": "Are you sure? (yes/no)",
		"":                         "Password:",
		"a\u202eb":                 "a b",
	} {
		if got := cleanPrompt(in); got != want {
			t.Errorf("cleanPrompt(%q) = %q, want %q", in, got, want)
		}
	}
	if got := cleanPrompt(strings.Repeat("x", 300)); len([]rune(got)) != 200 {
		t.Errorf("long prompts are cut to 200 characters, got %d", len([]rune(got)))
	}
}

func execute(t *testing.T, args ...string) (int, string) {
	t.Helper()
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	var stderr bytes.Buffer
	code := Execute("test", "offchat", args, &stderr)
	return code, stderr.String()
}

func TestUsageErrors(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"ask", "otp", "SMS"}, "either after -- or with -c"},
		{[]string{"ask", "otp", "SMS", "-c", "x", "--", "y"}, "either after -- or with -c"},
		{[]string{"ask", "otp", "--", "x"}, "want NAME and PROMPT"},
		{[]string{"ask", "bad name", "SMS", "--", "x"}, "name must match"},
		{[]string{"ask", "otp", "line\nbreak", "--", "x"}, "prompt must not contain"},
		{[]string{"ask", "otp", "SMS", "--env", "1BAD", "--", "x"}, "not a valid environment variable name"},
		{[]string{"ask", "otp", "SMS", "--key-bits", "1024", "--", "x"}, "--key-bits"},
		{[]string{"ask", "otp", "SMS", "--tunnel", "--server", "http://x", "--", "x"}, "none of the others"},
		{[]string{"run", "--", "x"}, "want SECRET"},
		{[]string{"server"}, "--origin and --data-dir are required"},
	}
	for _, c := range cases {
		code, stderr := execute(t, c.args...)
		if code != ExitUsage || !strings.Contains(stderr, c.want) {
			t.Errorf("%q: exit %d, stderr %q; want %d and %q", c.args, code, stderr, ExitUsage, c.want)
		}
	}
}

func TestAnswerWithNothingOpen(t *testing.T) {
	code, stderr := execute(t, "answer")
	if code != ExitFailure || !strings.Contains(stderr, "no open question") {
		t.Errorf("exit %d, stderr %q", code, stderr)
	}
}

func TestAskpassName(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("OFFCHAT_ASKPASS", "nonsense")
	var stderr bytes.Buffer
	if code := Execute("test", "/usr/local/bin/offchat-askpass", []string{"Password:"}, &stderr); code != ExitUsage ||
		!strings.Contains(stderr.String(), "askpass must be") {
		t.Errorf("offchat-askpass must run the askpass command: exit %d, %q", code, stderr.String())
	}
}
