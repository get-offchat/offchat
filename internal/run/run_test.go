//go:build unix

package run

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The test binary doubles as the command and as a small offchat that runs it (see TestMain).
const helperEnv = "OFFCHAT_RUN_HELPER"

func TestMain(m *testing.M) {
	switch os.Getenv(helperEnv) {
	case "":
		os.Exit(m.Run())
	case "runner": // run the rest of os.Args as the command, as offchat would
		_ = os.Setenv(helperEnv, os.Getenv("OFFCHAT_CMD_MODE")) // the command's role, inherited by it
		mask := os.Getenv("MASK")
		opts := Options{Argv: os.Args[1:], Secret: []byte(os.Getenv("SECRET")), EnvVar: "OFFCHAT_SECRET",
			Stdin: os.Getenv("STDIN") == "1", Mask: mask}
		out, errOut, warning := Streams(opts)
		if warning != "" {
			fmt.Fprintln(os.Stderr, "offchat:", warning)
		}
		code, err := Run(context.Background(), opts, out, errOut)
		if err != nil {
			fmt.Fprintln(os.Stderr, "offchat:", err)
		}
		os.Exit(code)
	default:
		os.Exit(commandHelper(os.Getenv(helperEnv)))
	}
}

// commandHelper plays the command that receives the secret.
func commandHelper(mode string) int {
	switch mode {
	case "print-env":
		s := os.Getenv("OFFCHAT_SECRET")
		fmt.Println("out", s)
		fmt.Print(s[:3])
		time.Sleep(100 * time.Millisecond) // a secret split across two writes
		fmt.Println(s[3:], "end")
		fmt.Fprintln(os.Stderr, "err", s)
		return 9
	case "read-stdin":
		b, _ := io.ReadAll(os.Stdin)
		_, inEnv := os.LookupEnv("OFFCHAT_SECRET")
		fmt.Printf("got %s env=%v\n", b, inEnv)
		return 0
	case "pid":
		fmt.Println(os.Getpid())
		return 0
	case "kill-self":
		_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
		time.Sleep(5 * time.Second)
		return 0
	case "wait-signal":
		fmt.Println("ready")
		time.Sleep(30 * time.Second)
		return 0
	case "background":
		// Leave a process behind that keeps stdout open, then exit.
		cmd := exec.CommandContext(context.Background(), os.Args[0])
		cmd.Env = append(os.Environ(), helperEnv+"=wait-signal")
		cmd.Stdout = os.Stdout
		_ = cmd.Start()
		fmt.Println("started")
		return 0
	}
	return 99
}

type result struct {
	code           int
	stdout, stderr string
	pid            int
}

func runner(t *testing.T, mode, mask, secret string, stdin bool) result {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], os.Args[0])
	cmd.Env = append(os.Environ(), helperEnv+"=runner", "MASK="+mask, "SECRET="+secret, "OFFCHAT_CMD_MODE="+mode)
	if stdin {
		cmd.Env = append(cmd.Env, "STDIN=1")
	}
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return result{code: code, stdout: stdout.String(), stderr: stderr.String(), pid: cmd.Process.Pid}
}

func TestMaskedOutputAndExitStatus(t *testing.T) {
	r := runner(t, "print-env", "auto", "correct horse", false)
	if r.code != 9 {
		t.Fatalf("exit %d, want the command's 9; stderr %q", r.code, r.stderr)
	}
	if r.stdout != "out ***\n*** end\n" {
		t.Errorf("stdout %q", r.stdout)
	}
	if !strings.Contains(r.stderr, "err ***\n") || strings.Contains(r.stdout+r.stderr, "correct horse") {
		t.Errorf("stderr %q", r.stderr)
	}
	if r := runner(t, "print-env", "never", "correct horse", false); !strings.Contains(r.stdout, "correct horse") {
		t.Errorf("never masks nothing: %q", r.stdout)
	}
}

func TestStdinDelivery(t *testing.T) {
	r := runner(t, "read-stdin", "auto", "correct horse", true)
	if r.code != 0 || r.stdout != "got *** env=false\n" {
		t.Errorf("code %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
	}
}

func TestShortSecretsAreNotMasked(t *testing.T) {
	r := runner(t, "read-stdin", "auto", "12", true)
	if r.stdout != "got 12 env=false\n" || !strings.Contains(r.stderr, "shorter than 4 bytes") {
		t.Errorf("stdout %q stderr %q", r.stdout, r.stderr)
	}
}

func TestSignalDeathIsReportedLikeAShell(t *testing.T) {
	if r := runner(t, "kill-self", "always", "correct horse", false); r.code != 128+int(syscall.SIGTERM) {
		t.Errorf("exit %d, want %d", r.code, 128+int(syscall.SIGTERM))
	}
}

func TestBackgroundProcessesDoNotHoldOffchat(t *testing.T) {
	start := time.Now()
	r := runner(t, "background", "always", "correct horse", false)
	if r.code != 0 || !strings.HasPrefix(r.stdout, "started") {
		t.Fatalf("code %d stdout %q", r.code, r.stdout)
	}
	if time.Since(start) > 10*time.Second {
		t.Error("offchat waited for a background process")
	}
}

func TestSigintIsForwardedWithoutATerminal(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), os.Args[0], os.Args[0])
	cmd.Env = append(os.Environ(), helperEnv+"=runner", "MASK=always", "SECRET=correct horse", "OFFCHAT_CMD_MODE=wait-signal")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, _ := bufio.NewReader(stdout).ReadString('\n')
	if line != "ready\n" {
		t.Fatalf("got %q", line)
	}
	_ = cmd.Process.Signal(syscall.SIGINT)
	_ = cmd.Wait()
	if got := cmd.ProcessState.ExitCode(); got != 128+int(syscall.SIGINT) {
		t.Errorf("exit %d, want %d (the command died of the forwarded SIGINT)", got, 128+int(syscall.SIGINT))
	}
}

func TestExecReplacesTheProcess(t *testing.T) {
	r := runner(t, "pid", "never", "correct horse", false)
	if strings.TrimSpace(r.stdout) != fmt.Sprint(r.pid) {
		t.Errorf("command pid %q, offchat pid %d: exec must keep the pid", r.stdout, r.pid)
	}
}
