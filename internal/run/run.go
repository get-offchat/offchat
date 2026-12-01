// Package run runs the one command that receives a secret: through an environment variable or its
// standard input, with termination signals forwarded and the secret masked in output that is not a
// terminal.
package run

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"sync"
	"time"

	"golang.org/x/term"
)

// Exit codes besides the command's own.
const (
	ExitNotFound    = 127
	ExitInterrupted = 130
)

// pumpGrace is how long output is still copied after the command exits. A background process the
// command started may keep the pipes open; offchat does not wait for it.
const pumpGrace = time.Second

// Options describes how the command gets the secret.
type Options struct {
	Argv   []string // the command, as run
	Secret []byte
	EnvVar string // environment variable for the secret; ignored with Stdin
	Stdin  bool   // write the secret to the command's standard input instead
	// Mask: "auto" masks only streams that are not a terminal, "always" masks both, "never" masks none.
	Mask string
}

// Streams reports which of stdout and stderr get masked, and a warning to show (or "").
func Streams(opts Options) (stdout, stderr bool, warning string) {
	switch opts.Mask {
	case "never":
		return false, false, ""
	case "always":
		stdout, stderr = true, true
	default:
		stdout, stderr = !isTerminal(os.Stdout), !isTerminal(os.Stderr)
	}
	if (stdout || stderr) && len(opts.Secret) < MinMaskBytes {
		return false, false, fmt.Sprintf("the secret is shorter than %d bytes; output is not masked", MinMaskBytes)
	}
	return stdout, stderr, ""
}

func isTerminal(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }

// Run runs the command once and returns its exit status (128+N if signal N killed it). Without stdin
// delivery and masking, on POSIX, it replaces this process with the command and does not return.
func Run(ctx context.Context, opts Options, maskOut, maskErr bool) (int, error) {
	path, err := exec.LookPath(opts.Argv[0])
	if err != nil {
		return ExitNotFound, fmt.Errorf("command not found: %s", opts.Argv[0])
	}
	env := os.Environ()
	if !opts.Stdin {
		env = append(env, opts.EnvVar+"="+string(opts.Secret))
	}
	if !opts.Stdin && !maskOut && !maskErr && canExec {
		// Signals, the exit status and the process id are the command's own; nothing of offchat,
		// including its copy of the secret, outlives the exec.
		return 0, execve(path, opts.Argv, env)
	}
	return child(ctx, path, opts, env, maskOut, maskErr)
}

// child runs the command and waits for it. Cancelling ctx kills it; callers pass a context that is not
// cancelled, since signals are forwarded instead.
func child(ctx context.Context, path string, opts Options, env []string, maskOut, maskErr bool) (int, error) {
	cmd := exec.CommandContext(ctx, path, opts.Argv[1:]...) //nolint:gosec // running the approved command is the point
	cmd.Env = env
	if !opts.Stdin {
		cmd.Stdin = os.Stdin
	}
	if !maskOut {
		cmd.Stdout = os.Stdout
	}
	if !maskErr {
		cmd.Stderr = os.Stderr
	}
	var stdin io.WriteCloser
	if opts.Stdin {
		var err error
		if stdin, err = cmd.StdinPipe(); err != nil {
			return 1, err
		}
	}
	// Our own pipes, not cmd.StdoutPipe: Wait closes those as soon as the command exits, which could
	// drop output that is still in the pipe.
	type pump struct {
		r    *os.File
		sink io.Writer
	}
	var pumps []pump
	var writeEnds []*os.File
	for _, s := range []struct {
		on     bool
		target *io.Writer
		sink   io.Writer
	}{{maskOut, &cmd.Stdout, os.Stdout}, {maskErr, &cmd.Stderr, os.Stderr}} {
		if !s.on {
			continue
		}
		r, w, err := os.Pipe()
		if err != nil {
			return 1, err
		}
		writeEnds = append(writeEnds, w)
		*s.target = w
		pumps = append(pumps, pump{r, s.sink})
	}

	signals := make(chan os.Signal, 4)
	signal.Notify(signals, forwardedSignals...)
	defer signal.Stop(signals)
	err := cmd.Start()
	for _, w := range writeEnds { // the command has its copies now; ours would keep EOF from coming
		_ = w.Close()
	}
	if err != nil {
		return 1, err
	}
	go forward(cmd.Process, signals)

	var wg sync.WaitGroup
	for _, p := range pumps {
		wg.Go(func() { _ = Pump(p.sink, p.r, opts.Secret) })
	}
	if stdin != nil {
		// The command may exit or close stdin without reading everything; that is its choice.
		_, _ = stdin.Write(opts.Secret)
		_ = stdin.Close()
	}
	waitErr := cmd.Wait()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(pumpGrace):
	}
	return exitStatus(cmd, waitErr)
}

func forward(p *os.Process, signals <-chan os.Signal) {
	stdinIsTerminal := isTerminal(os.Stdin)
	for s := range signals {
		if isInterrupt(s) && stdinIsTerminal {
			continue // Ctrl-C at a terminal already reached the command (same process group)
		}
		_ = p.Signal(s)
	}
}

func exitStatus(cmd *exec.Cmd, waitErr error) (int, error) {
	var exitErr *exec.ExitError
	if waitErr != nil && !errors.As(waitErr, &exitErr) {
		return 1, waitErr
	}
	if sig, ok := signaled(cmd.ProcessState); ok {
		return 128 + sig, nil
	}
	return cmd.ProcessState.ExitCode(), nil
}
