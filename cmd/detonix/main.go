// Command detonix is the Detonix CLI.
package main

import (
	"os"

	"github.com/osaljehani/detonix/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:], cli.Env{Home: os.Getenv("DETONIX_HOME")}))
}
