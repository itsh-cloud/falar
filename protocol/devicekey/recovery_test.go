package devicekey

import (
	"crypto/rand"
	"errors"
	"regexp"
	"strings"
	"testing"

	"falar.dev/falar/protocol/internal/b32"
)

var recoveryPattern = regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{5}(-[0-9A-HJKMNP-TV-Z]{5}){10}-[0-9A-HJKMNP-TV-Z]{3}$`)

func randomSeed(t *testing.T) Seed {
	t.Helper()
	var s Seed
	rand.Read(s[:])
	return s
}

func TestRecoveryRoundTrip(t *testing.T) {
	var ones Seed
	for i := range ones {
		ones[i] = 0xff
	}
	seeds := []Seed{{}, ones}
	for range 50 {
		seeds = append(seeds, randomSeed(t))
	}
	for _, seed := range seeds {
		s := seed.RecoveryString()
		if !recoveryPattern.MatchString(s) {
			t.Fatalf("recovery string %q does not match the display format", s)
		}
		got, err := ParseRecoveryString(s)
		if err != nil || got != seed {
			t.Fatalf("ParseRecoveryString(%q) = %x, %v; want %x", s, got, err, seed)
		}
	}
}

func TestRecoveryNormalization(t *testing.T) {
	tested := 0
	for tested < 20 {
		seed := randomSeed(t)
		s := seed.RecoveryString()
		if !strings.Contains(s, "0") || !strings.Contains(s, "1") {
			continue
		}
		tested++
		ones := 0
		aliased := strings.Map(func(r rune) rune {
			switch r {
			case '0':
				return 'O'
			case '1':
				ones++
				if ones%2 == 0 {
					return 'L'
				}
				return 'I'
			}
			return r
		}, s)
		variants := []string{
			strings.ToLower(s),
			strings.ReplaceAll(s, "-", " "),
			strings.ReplaceAll(s, "-", ""),
			" \t" + strings.ReplaceAll(s, "-", "\n") + " \n",
			aliased,
			strings.ToLower(aliased),
		}
		for _, v := range variants {
			got, err := ParseRecoveryString(v)
			if err != nil || got != seed {
				t.Fatalf("ParseRecoveryString(%q) = %x, %v; want %x", v, got, err, seed)
			}
		}
	}
}

func TestRecoveryEveryTypoDetected(t *testing.T) {
	isTypoErr := func(err error) bool {
		return errors.Is(err, ErrRecoveryChecksum) || errors.Is(err, ErrRecoveryFormat)
	}
	for range 100 {
		s := strings.ReplaceAll(randomSeed(t).RecoveryString(), "-", "")
		sym := []byte(s)
		for i := range sym {
			orig := sym[i]
			for j := range len(b32.Alphabet) {
				if b32.Alphabet[j] == orig {
					continue
				}
				sym[i] = b32.Alphabet[j]
				if _, err := ParseRecoveryString(string(sym)); !isTypoErr(err) {
					t.Fatalf("substitution at %d in %q gave %v", i, sym, err)
				}
			}
			sym[i] = orig
		}
		for i := range len(sym) - 1 {
			if sym[i] == sym[i+1] {
				continue
			}
			sym[i], sym[i+1] = sym[i+1], sym[i]
			if _, err := ParseRecoveryString(string(sym)); !isTypoErr(err) {
				t.Fatalf("swap at %d in %q gave %v", i, sym, err)
			}
			sym[i], sym[i+1] = sym[i+1], sym[i]
		}
	}
}

func TestRecoveryFormatErrors(t *testing.T) {
	s := strings.ReplaceAll(randomSeed(t).RecoveryString(), "-", "")
	for _, bad := range []string{"", s[:57], s + "0", s[:10] + "U" + s[11:], s[:10] + "*" + s[11:], s[:10] + "\u00e9" + s[11:]} {
		if _, err := ParseRecoveryString(bad); !errors.Is(err, ErrRecoveryFormat) {
			t.Errorf("ParseRecoveryString(%q) = %v, want ErrRecoveryFormat", bad, err)
		}
	}

	// A valid checksum over nonzero pad bits is still malformed.
	seed := randomSeed(t)
	data := b32.Symbols(seed[:])
	data[recoveryDataSymbols-1] |= 1
	sum := b32.Checksum(recoveryHRP, data)
	if _, err := ParseRecoveryString(b32.Format(append(data, sum[:]...))); !errors.Is(err, ErrRecoveryFormat) {
		t.Errorf("nonzero pad bits gave %v, want ErrRecoveryFormat", err)
	}
}
