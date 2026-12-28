// Copyright 2026 The Cockroach Authors.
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

package rfmt

import (
	"errors"
	origFmt "fmt"
	"math"
	"reflect"
	"testing"

	i "github.com/cockroachdb/redact/interfaces"
	m "github.com/cockroachdb/redact/internal/markers"
	w "github.com/cockroachdb/redact/internal/redact"
)

type (
	namedString     string
	namedInt        int
	safeString      string
	safeInt8        int8
	registered      string
	registeredInt   uint16
	stringer        string
	intStringer     int
	safeStringer    struct{ s string }
	hashStringer    string
	ptrStringer     struct{ s string }
	panicStringer   struct{}
	formatter       string
	safeFormatter   []interface{}
	safeFormatterf  []interface{}
	safeMessager    string
	goStringer      string
	safeAndHash     string
	stringerAndErr  string
	embeddedWrapper struct{ i.SafeValue }
)

func (safeString) SafeValue()          {}
func (safeInt8) SafeValue()            {}
func (s stringer) String() string      { return "S" + string(s) }
func (s intStringer) String() string   { return origFmt.Sprintf("I%d", int(s)) }
func (s safeStringer) String() string  { return s.s }
func (safeStringer) SafeValue()        {}
func (s hashStringer) String() string  { return string(s) }
func (hashStringer) HashValue()        {}
func (s *ptrStringer) String() string  { return s.s }
func (panicStringer) String() string   { panic("boom ‹x›") }
func (s goStringer) GoString() string  { return "G" + string(s) }
func (safeAndHash) SafeValue()         {}
func (safeAndHash) HashValue()         {}
func (stringerAndErr) String() string  { return "string" }
func (s stringerAndErr) Error() string { return string(s) }
func (s safeMessager) SafeMessage() string {
	return string(s)
}
func (f formatter) Format(s origFmt.State, verb rune) {
	origFmt.Fprintf(s, "F%c%s", verb, string(f))
}
func (f safeFormatter) SafeFormat(p i.SafePrinter, _ rune) {
	p.SafeString("<")
	p.Print(f...)
	p.Print(f[0])
	p.Print(f[0])
	p.UnsafeString("u")
	p.Print(f...)
	p.SafeString(">")
}
func (f safeFormatterf) SafeFormat(p i.SafePrinter, verb rune) {
	for _, a := range f {
		p.Printf("%v,%s,%d;", a, a, a)
	}
	origFmt.Fprint(p, f...)
}

func init() {
	RegisterSafeType(reflect.TypeOf(registered("")))
	RegisterSafeType(reflect.TypeOf(registeredInt(0)))
}

// TestSimpleArgs verifies that the fast path for simple arguments does not
// change the output.
func TestSimpleArgs(t *testing.T) {
	var values []interface{}
	for _, s := range []string{
		"", "a", " ", "a b", "\n", "a\nb", "\na\n", "‹a›", "†", "…", "é", "a\xe2", "\xe2\x80", "\x00", "%d",
	} {
		values = append(values,
			s, namedString(s), safeString(s), registered(s), stringer(s), safeStringer{s}, &safeStringer{s},
			hashStringer(s), &ptrStringer{s}, ptrStringer{s}, formatter(s), safeMessager(s), goStringer(s),
			safeAndHash(s), stringerAndErr(s), errors.New(s), i.SafeString(s), i.HashString(s), []byte(s),
			m.RedactableString("‹"+s+"›"), m.RedactableString(s), m.RedactableBytes(s), []string{s},
			struct{ A interface{} }{s}, reflect.ValueOf(s), reflect.ValueOf(stringer(s)))
	}
	for _, n := range []int64{0, 1, -1, 127, math.MinInt64, math.MaxInt64} {
		values = append(values,
			int(n), int8(n), int16(n), int32(n), n, uint(n), uint8(n), uint16(n), uint32(n), uint64(n), uintptr(n),
			namedInt(n), safeInt8(n), registeredInt(n), intStringer(n), i.SafeInt(n), i.SafeUint(n), i.SafeRune(n),
			i.SafeByte(n), i.HashInt(n), i.HashUint(n), float64(n), []int64{n}, reflect.ValueOf(n))
	}
	values = append(values, nil, true, 1.5, 2i, (*ptrStringer)(nil), (*safeStringer)(nil), panicStringer{},
		(*int)(nil), map[string]int{"a": 1}, embeddedWrapper{w.Safe("a")}, embeddedWrapper{})

	formats := []string{
		"%v", "%s", "%d", "%x", "%q", "%c", "%t", "%w", "%T", "%+v", "%#v", "%+d", "% d", "%05d", "%-5sX", "%5v",
		"%.1s", "%[1]v %[1]s", "a%vb", "‹%v", "%v›", "%v\n", "\xe2%s", "%v%v", "%s%v", "%v %d", "%z", "%!",
	}
	contexts := []struct {
		name string
		wrap func(interface{}) interface{}
	}{
		{"plain", func(v interface{}) interface{} { return v }},
		{"safe", func(v interface{}) interface{} { return w.Safe(v) }},
		{"safe-safe", func(v interface{}) interface{} { return w.Safe(w.Safe(v)) }},
		{"unsafe", func(v interface{}) interface{} { return w.Unsafe(v) }},
		{"unsafe-safe", func(v interface{}) interface{} { return w.Unsafe(w.Safe(v)) }},
		{"safe-unsafe", func(v interface{}) interface{} { return w.Safe(w.Unsafe(v)) }},
		{"slice", func(v interface{}) interface{} { return []interface{}{v, v} }},
		{"formatter", func(v interface{}) interface{} { return safeFormatter{v, "x", v} }},
		{"formatterf", func(v interface{}) interface{} { return safeFormatterf{v, "x", v} }},
		{"safe-formatter", func(v interface{}) interface{} { return w.Safe(safeFormatter{v, "x", v}) }},
		{"unsafe-formatter", func(v interface{}) interface{} { return w.Unsafe(safeFormatter{v, "x", v}) }},
	}

	// run returns the outputs of all variants of printing a and c.
	run := func(a, c interface{}) (res []string) {
		for _, f := range formats {
			res = append(res, string(Sprintf(f, a, c)))
		}
		return append(res, string(Sprint(a)), string(Sprint(a, c)), string(Sprint("x", a, "y", c)),
			string(Sprintln(a, c)), string(Append([]byte("p"), a)), string(Append([]byte("p"), a, c)), string(Appendf([]byte("p"), "%v|%s", a, c)))
	}
	defer func() { testingDisableFastPath = false }()
	n := 0
	for _, ctx := range contexts {
		for vi, v := range values {
			// Combine each value with some others, since adjacent unsafe values are
			// merged.
			for _, other := range []interface{}{"z", w.Safe("z"), 7, values[(vi*7+3)%len(values)]} {
				a, c := ctx.wrap(v), other
				testingDisableFastPath = true
				expected := run(a, c)
				testingDisableFastPath = false
				actual := run(a, c)
				for k := range expected {
					n++
					if expected[k] != actual[k] {
						t.Errorf("%s %T(%v) with %T, output %d: expected %q, got %q",
							ctx.name, v, v, other, k, expected[k], actual[k])
					}
				}
			}
		}
	}
	t.Logf("compared %d outputs", n)
}

// TestSimpleArgsUseFastPath verifies that the common cases do not regress to
// the general code.
func TestSimpleArgsUseFastPath(t *testing.T) {
	p := newPrinter()
	defer p.free()
	for _, v := range []interface{}{
		"a", 1, int64(1), uint32(1), namedInt(1), safeString("a"), safeInt8(1), registered("a"), stringer("a"),
		safeStringer{"a"}, &safeStringer{"a"}, w.Safe("a"), w.Safe(1), w.Safe(stringer("a")),
		m.RedactableString("a"),
	} {
		if !p.printSimpleArg(v, 'v') {
			t.Errorf("%T is not handled by the fast path", v)
		}
	}
}
