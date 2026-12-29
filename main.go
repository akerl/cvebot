// Package main is the entrypoint for cvebot
package main

import (
	"fmt"
	"os"

	"github.com/akerl/cvebot/cmd"
)

func main() {
	if err := cmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
