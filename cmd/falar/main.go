// Command falar connects agent sessions across machines.
package main

import (
	"os"

	"falar.dev/falar/internal/cli"
)

func main() {
	os.Exit(cli.Main())
}
