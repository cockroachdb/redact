// Copyright 2021 The Cockroach Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
// implied. See the License for the specific language governing
// permissions and limitations under the License.

package escape

import (
	"bytes"
	"math/rand"
	"testing"
	"unicode/utf8"

	m "github.com/cockroachdb/redact/internal/markers"
)

func TestInternalEscape(t *testing.T) {
	testCases := []struct {
		input    []byte
		start    int
		bnl      bool
		strip    bool
		expected string
	}{
		{nil, 0, false, false, ""},
		{[]byte(""), 0, false, false, ""},
		{[]byte("abc"), 0, false, false, "abc"},
		{[]byte("‹abc›"), 0, false, false, "?abc?"},
		{[]byte("‹abc›"), 3, false, false, "‹abc?"},
		{[]byte("‹abc›def›ghi"), 3, false, false, "‹abc?def?ghi"},
		{[]byte("‹abc›"), len([]byte("‹abc›")), false, false, "‹abc›"},
		{[]byte("‹abc›‹def›"), len([]byte("‹abc›")), false, false, "‹abc›?def?"},
		{[]byte("‹abc›\n‹d\nef›"), len([]byte("‹abc›")), false, false, "‹abc›\n?d\nef?"},
		{[]byte("abc\n‹d\nef›\n \n\n "), len([]byte("abc")), true, false, "abc›\n‹?d›\n‹ef?›\n‹ ›\n\n‹ "},
		{[]byte("abc\n‹d\nef›\n \n\n "), len([]byte("abc")), true, true, "abc›\n‹?d›\n‹ef?"},
		{[]byte("‹abc› ‹def›"), len([]byte("‹abc› ")), true, true, "‹abc› ?def?"},
		{[]byte("abc‹\ndef"), len([]byte("abc‹")), true, true, "abc\n‹def"},
		{[]byte("†abc"), 0, false, false, "?abc"},
		{[]byte("‹†abc›"), 3, false, false, "‹?abc?"},
		{[]byte("hello†world"), 0, false, false, "hello?world"},
	}

	for _, tc := range testCases {
		actual := string(InternalEscapeBytes(tc.input, tc.start, tc.bnl, tc.strip))
		if actual != tc.expected {
			t.Errorf("%q/%d: expected %q, got %q", string(tc.input), tc.start, tc.expected, actual)
		}
	}
}

// referenceEscapeBytes is a straightforward implementation of
// InternalEscapeBytes.
func referenceEscapeBytes(b []byte, startLoc int, breakNewLines, strip bool) []byte {
	for strip && len(b) > startLoc && (b[len(b)-1] == '\n' || b[len(b)-1] == ' ') {
		b = b[:len(b)-1]
	}
	res := append([]byte(nil), b[:startLoc]...)
	for i := startLoc; i < len(b); {
		if breakNewLines && b[i] == '\n' {
			if bytes.HasSuffix(res, m.StartBytes) {
				res = res[:len(res)-len(m.StartBytes)]
			} else {
				res = append(res, m.EndBytes...)
			}
			for ; i < len(b) && b[i] == '\n'; i++ {
				res = append(res, '\n')
			}
			res = append(res, m.StartBytes...)
			continue
		}
		escaped := false
		for _, marker := range [][]byte{m.StartBytes, m.EndBytes, m.HashPrefixBytes} {
			if bytes.HasPrefix(b[i:], marker) {
				res = append(res, m.EscapeMarkBytes...)
				i += len(marker)
				escaped = true
				break
			}
		}
		if !escaped {
			res = append(res, b[i])
			i++
		}
	}
	if r, s := utf8.DecodeLastRune(b); s == 1 && r == utf8.RuneError {
		res = append(res, m.EscapeMarkBytes...)
	}
	return res
}

func TestInternalEscapeBytesRandom(t *testing.T) {
	// The pieces include characters that share a prefix with the markers, and
	// incomplete characters.
	pieces := []string{"a", "xyz", " ", "\n", "‹", "›", "†", "…", "é", "\xe2", "\xe2\x80", "\x80", "\x00"}
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 100000; i++ {
		var s string
		for j := rng.Intn(8); j > 0; j-- {
			s += pieces[rng.Intn(len(pieces))]
		}
		startLoc := rng.Intn(len(s) + 1)
		breakNewLines, strip := rng.Intn(2) == 0, rng.Intn(2) == 0
		expected := referenceEscapeBytes([]byte(s), startLoc, breakNewLines, strip)
		actual := InternalEscapeBytes([]byte(s), startLoc, breakNewLines, strip)
		if !bytes.Equal(expected, actual) {
			t.Fatalf("InternalEscapeBytes(%q, %d, %t, %t): expected %q, got %q",
				s, startLoc, breakNewLines, strip, expected, actual)
		}
	}
}

func BenchmarkInternalEscapeBytes(b *testing.B) {
	for _, bc := range []struct {
		name  string
		input []byte
	}{
		{"plain/len=4", bytes.Repeat([]byte("a"), 4)},
		{"plain/len=64", bytes.Repeat([]byte("a"), 64)},
		{"plain/len=1024", bytes.Repeat([]byte("a"), 1024)},
		{"marker-first/len=64", append([]byte("‹"), bytes.Repeat([]byte("a"), 61)...)},
		{"marker-last/len=64", append(bytes.Repeat([]byte("a"), 61), "‹"...)},
	} {
		b.Run(bc.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				_ = InternalEscapeBytes(bc.input, 0, true, false)
			}
		})
	}
}
