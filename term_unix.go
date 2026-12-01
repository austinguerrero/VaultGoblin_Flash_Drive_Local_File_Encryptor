//go:build !windows

package main

import (
	"os"
	"os/exec"
)

// hideInput turns off typed-character echo so the password isn't shown.
func hideInput() (restore func()) {
	stty := func(arg string) error {
		c := exec.Command("stty", arg)
		c.Stdin = os.Stdin
		return c.Run()
	}
	if stty("-echo") != nil {
		return func() {}
	}
	return func() { stty("echo") }
}
