//go:build !linux

package main

import "testing"

func assertNonDumpable(*testing.T) {}
