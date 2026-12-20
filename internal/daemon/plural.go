package daemon

import "fmt"

// plural writes n with the noun's form for it.
func plural[N ~int | ~uint64](n N, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func isAre[N ~int | ~uint64](n N) string {
	if n == 1 {
		return "is"
	}
	return "are"
}

func wasWere[N ~int | ~uint64](n N) string {
	if n == 1 {
		return "was"
	}
	return "were"
}
