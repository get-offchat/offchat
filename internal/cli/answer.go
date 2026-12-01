package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/get-offchat/offchat/internal/ask"
)

func newAnswerCmd() *cobra.Command {
	var deny bool
	cmd := &cobra.Command{
		Use:   "answer [ID]",
		Short: "answer an open 'offchat ask' question from this terminal",
		Long: `Answer a question that 'offchat ask' is waiting for on this computer, without a browser.
Shows the question and the exact command, then reads the answer without echoing it.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runAnswer(cmd, args, deny)
		},
	}
	cmd.Flags().BoolVar(&deny, "deny", false, "refuse the question instead of answering it")
	return cmd
}

func runAnswer(cmd *cobra.Command, args []string, deny bool) error {
	out := cmd.OutOrStdout()
	pending, err := ask.ListPending()
	if err != nil {
		return exitf(ExitFailure, "%w", err)
	}
	if len(args) == 1 {
		var match []ask.Pending
		for _, p := range pending {
			if strings.HasPrefix(p.ID, args[0]) {
				match = append(match, p)
			}
		}
		pending = match
	}
	in := bufio.NewReader(os.Stdin)
	var p ask.Pending
	switch len(pending) {
	case 0:
		return exitf(ExitFailure, "no open question on this computer")
	case 1:
		p = pending[0]
	default:
		if p, err = choose(out, in, pending); err != nil {
			return err
		}
	}

	ctx := cmd.Context()
	v, err := ask.Fetch(ctx, p)
	if err != nil {
		return exitf(ExitFailure, "%w", err)
	}
	if v.Status != "pending" {
		return exitf(ExitFailure, "the question is already %s", v.Status)
	}
	_, _ = fmt.Fprintf(out, "The requester asks: %s\nThe answer goes to one run of: %s\n", v.Prompt, v.Command)
	if deny {
		if err := ask.Deny(ctx, p); err != nil {
			return exitf(ExitFailure, "%w", err)
		}
		_, _ = fmt.Fprintln(out, "Denied.")
		return nil
	}
	_, _ = fmt.Fprint(out, "Answer (not shown; empty to cancel): ")
	answer, err := readSecret(in)
	_, _ = fmt.Fprintln(out)
	if err != nil {
		return exitf(ExitFailure, "%w", err)
	}
	defer clear(answer)
	if len(answer) == 0 {
		return exitf(ExitFailure, "cancelled; the question is still open")
	}
	if err := ask.Answer(ctx, p, v, answer); err != nil {
		return exitf(ExitFailure, "%w", err)
	}
	_, _ = fmt.Fprintln(out, "Sent. It reaches that one command, once.")
	return nil
}

func choose(out io.Writer, in *bufio.Reader, pending []ask.Pending) (ask.Pending, error) {
	for i, p := range pending {
		_, _ = fmt.Fprintf(out, "%d) %s: %s\n   for: %s (open %s more)\n", i+1, p.Name, p.Prompt, p.Command,
			time.Until(p.Expires).Round(time.Second))
	}
	_, _ = fmt.Fprint(out, "Which one? ")
	line, err := in.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return ask.Pending{}, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil || n < 1 || n > len(pending) {
		return ask.Pending{}, exitf(ExitUsage, "choose a number from 1 to %d", len(pending))
	}
	return pending[n-1], nil
}

// readSecret reads one line without echo from a terminal, or as is from a pipe.
func readSecret(in *bufio.Reader) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		return term.ReadPassword(fd)
	}
	line, err := in.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return []byte(strings.TrimRight(string(line), "\r\n")), nil
}
