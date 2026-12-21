//go:build !linux

// Package harden keeps the process's secrets off disk
package harden

// Memory does nothing where mlockall isn't wired up (see harden_linux.go for
// what it does on Linux). Memory hardening is Linux-only for now.
func Memory(_ bool) {}
