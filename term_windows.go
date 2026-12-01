//go:build windows

package main

import "syscall"

// hideInput turns off typed-character echo so the password isn't shown.
func hideInput() (restore func()) {
	const enableEchoInput = 0x0004
	h := syscall.Handle(syscall.Stdin)
	var mode uint32
	if syscall.GetConsoleMode(h, &mode) != nil {
		return func() {}
	}
	set := syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleMode")
	set.Call(uintptr(h), uintptr(mode&^enableEchoInput))
	return func() { set.Call(uintptr(h), uintptr(mode)) }
}
