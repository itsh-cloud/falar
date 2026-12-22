package cli

import "falar.dev/falar/internal/textsafe"

// escape makes a string from a peer or the relay safe to print.
func escape(s string) string { return textsafe.Escape(s) }
