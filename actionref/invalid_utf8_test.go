// Copyright 2026 Tymofii Pidlisnyi. Apache-2.0 license. See LICENSE.

package actionref

import (
	"testing"
	"time"
	"unicode/utf8"
)

// invalidUTF8Inputs are scope strings that are not valid UTF-8. GO-2026-5970
// reports that golang.org/x/text/unicode/norm can loop forever on invalid UTF-8
// before v0.39.0, and both ComputeActionRef and CanonicalizeScopes pass the
// caller's scope through norm.NFC.String. Each input must return within the
// deadline, whatever the result.
var invalidUTF8Inputs = []string{
	// The input from the upstream fix's own test (golang/text 5ae8e578, normalize_test.go appendTestsNFC "illegal rune").
	"\xf3\xcc\x80",
	"payments:\xf3\xcc\x80",
	"\xff",
	"\xfe\xff",
	"\x80",
	"\xbf\xbf\xbf",
	"\xc3",
	"\xe2\x82",
	"\xf0\x9f\x98",
	"\xc0\xaf",
	"\xed\xa0\x80",
	"\xf4\x90\x80\x80",
	"e\xcc",
	"e\xcc\x81\xff",
	"\xcc\x81\xff\xcc\x81",
	"payments:\xff:write",
	"á\x80́\x80́",
	"\xe0\x80\x80̀̀̀",
	string([]byte{0xe1, 0x84, 0x80, 0xff, 0xe1, 0x85, 0xa1}),
}

func runWithDeadline(t *testing.T, name string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s did not return within 5s", name)
	}
}

func TestInvalidUTF8ScopeReturns(t *testing.T) {
	for _, in := range invalidUTF8Inputs {
		if utf8.ValidString(in) {
			t.Fatalf("test input %q is valid UTF-8", in)
		}
		in := in
		runWithDeadline(t, "ComputeActionRef "+quote(in), func() {
			_, _ = ComputeActionRef("did:example:agent", "payments.send", in, "2026-07-18T22:00:00Z")
		})
		runWithDeadline(t, "CanonicalizeScopes "+quote(in), func() {
			_, _ = CanonicalizeScopes([]string{in, "calendar:read"})
		})
		runWithDeadline(t, "ComputeActionRefScopes "+quote(in), func() {
			_, _ = ComputeActionRefScopes("did:example:agent", "payments.send", []string{in}, "2026-07-18T22:00:00Z")
		})
	}
}

func quote(s string) string {
	b := make([]byte, 0, len(s)*4)
	for i := 0; i < len(s); i++ {
		const hex = "0123456789abcdef"
		b = append(b, '\\', 'x', hex[s[i]>>4], hex[s[i]&0xf])
	}
	return string(b)
}
