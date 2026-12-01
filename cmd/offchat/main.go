// Command offchat is askpass for AI agents. See https://github.com/get-offchat/offchat.
package main

import (
	"os"

	"github.com/get-offchat/offchat/internal/cli"
)

// version is set at build time (-ldflags "-X main.version=...").
var version = "dev"

func main() {
	os.Exit(cli.Execute(version, os.Args[0], os.Args[1:], os.Stderr))
}
