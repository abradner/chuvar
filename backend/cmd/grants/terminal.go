package main

import "strings"

// safe, isBidiControl and truncate are copies of cmd/approver's. Scopes and subjects can come from an agent, and a control character
// in one could rewrite what the person reads before they decide.
func safe(s string) string {
	return strings.Map(func(r rune) rune {
		if r <= 0x1f || (r >= 0x7f && r <= 0x9f) || isBidiControl(r) { // C0, DEL and C1
			return ' '
		}
		return r
	}, s)
}

// isBidiControl reports whether r changes the direction of the text around it, and with it the order in which a line is read.
func isBidiControl(r rune) bool {
	switch r {
	case 0x061c, // Arabic Letter Mark
		0x200e, 0x200f, // LRM, RLM
		0x202a, 0x202b, 0x202c, 0x202d, 0x202e, // LRE, RLE, PDF, LRO, RLO
		0x2066, 0x2067, 0x2068, 0x2069: // LRI, RLI, FSI, PDI
		return true
	}
	return false
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
