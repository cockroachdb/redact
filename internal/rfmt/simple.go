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
	"reflect"
	"strconv"
	"strings"
	"unicode/utf8"

	i "github.com/cockroachdb/redact/interfaces"
	b "github.com/cockroachdb/redact/internal/buffer"
	m "github.com/cockroachdb/redact/internal/markers"
	w "github.com/cockroachdb/redact/internal/redact"
)

// testingDisableFastPath makes printSimpleArg do nothing, to compare the output
// with that of the general code.
var testingDisableFastPath = false

// simpleKind says how simpleArgText represents an argument.
type simpleKind int

const (
	// notSimple means that the argument has to be printed by the general code.
	notSimple simpleKind = iota
	// simpleString means that the text is the returned string.
	simpleString
	// simpleInt means that the text is the returned byte slice.
	simpleInt
	// simpleRedactable means that the text is the returned string, which is
	// already redactable.
	simpleRedactable
)

// intBuf is sufficient for the decimal representation of all 64-bit integers.
type intBuf [20]byte

// simpleArgText returns the text of the most common arguments: strings,
// integers, and types with a String method, for the verbs %v, %s and %d without
// flags. If safe is not already set, it determines whether the text is safe. buf
// provides storage for the result.
//
// The order in which the properties of arg are considered is the same as in
// printArg and handleMethods, so the result is what they would print.
func simpleArgText(
	arg interface{}, verb rune, safe bool, buf *intBuf,
) (kind simpleKind, str string, num []byte, isSafe bool) {
	if (verb != 'v' && verb != 's' && verb != 'd') || testingDisableFastPath {
		return notSimple, "", nil, false
	}
	if wrapped, ok := arg.(w.SafeWrapper); ok {
		safe, arg = true, wrapped.GetValue()
	}

	switch t := arg.(type) {
	case string:
		kind, str = simpleString, t
	case int:
		kind, num = simpleInt, strconv.AppendInt(buf[:0], int64(t), 10)
	case m.RedactableString:
		// The general code disregards the verb. Leave the odd case of %d to it.
		if verb == 'd' {
			return notSimple, "", nil, false
		}
		return simpleRedactable, string(t), nil, false
	case nil, w.UnsafeWrap, reflect.Value,
		i.SafeFormatter, i.SafeMessager, error, Formatter:
		return notSimple, "", nil, false
	case Stringer:
		if verb == 'd' {
			return notSimple, "", nil, false
		}
		var ok bool
		if str, ok = callString(t); !ok {
			return notSimple, "", nil, false
		}
		kind = simpleString
	default:
		switch v := reflect.ValueOf(arg); v.Kind() {
		case reflect.String:
			kind, str = simpleString, v.String()
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			kind, num = simpleInt, strconv.AppendInt(buf[:0], v.Int(), 10)
		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
			kind, num = simpleInt, strconv.AppendUint(buf[:0], v.Uint(), 10)
		default:
			return notSimple, "", nil, false
		}
	}
	if (kind == simpleString && verb == 'd') || (kind == simpleInt && verb == 's') {
		// The verb is invalid for the type.
		return notSimple, "", nil, false
	}

	if !safe {
		if _, ok := arg.(i.SafeValue); ok {
			safe = true
		} else if _, ok := arg.(i.HashValue); ok {
			return notSimple, "", nil, false
		} else {
			safe = safeTypeRegistry[reflect.TypeOf(arg)]
		}
	}
	return kind, str, num, safe
}

// printSimpleArg is a fast path of printArg for the arguments that are handled
// by simpleArgText. It returns false without having printed anything for all
// others.
//
// The output is the same as that of the general code. The fast path avoids the
// machinery that is needed to support arbitrary types, verbs and flags, and to
// restore the printer's state if a method of arg panics.
func (p *pp) printSimpleArg(arg interface{}, verb rune) bool {
	if p.fmt.fmtFlags != (fmtFlags{}) || p.erroring {
		return false
	}
	return p.printSimpleArgWithOverride(arg, verb, p.override)
}

func (p *pp) printSimpleArgWithOverride(arg interface{}, verb rune, override overrideMode) bool {
	if override == overrideUnsafe {
		return false
	}
	var buf intBuf
	kind, str, num, safe := simpleArgText(arg, verb, override == overrideSafe, &buf)
	if kind == notSimple {
		return false
	}

	prevMode := p.buf.GetMode()
	if kind == simpleRedactable {
		p.buf.SetMode(b.PreRedactable)
	} else if !safe {
		p.buf.SetMode(b.UnsafeEscaped)
	} else if override == noOverride {
		p.buf.SetMode(b.SafeEscaped)
	}
	if kind == simpleInt {
		p.buf.write(num)
	} else {
		p.buf.writeString(str)
	}
	p.buf.SetMode(prevMode)
	return true
}

// needsEscaping returns whether s contains anything that InternalEscapeBytes
// may have to change. If isRedactable is set, only its end is relevant.
func needsEscaping(s string, isSafe, isRedactable bool) bool {
	if len(s) == 0 {
		return false
	}
	if !isRedactable {
		// All markers start with the same byte, which the markers package verifies.
		if strings.IndexByte(s, m.StartS[0]) >= 0 || (!isSafe && strings.IndexByte(s, '\n') >= 0) {
			return true
		}
	}
	if s[len(s)-1] < utf8.RuneSelf {
		return false
	}
	r, size := utf8.DecodeLastRuneInString(s)
	return r == utf8.RuneError && size == 1
}

// appendSimpleArg appends the redactable representation of arg to dst if that
// doesn't require a printer. Otherwise, it returns false.
func appendSimpleArg(dst []byte, arg interface{}) (_ []byte, ok bool) {
	var buf intBuf
	kind, str, num, safe := simpleArgText(arg, 'v', false /* safe */, &buf)
	switch kind {
	case notSimple:
		return nil, false
	case simpleInt:
		if safe {
			return append(dst, num...), true
		}
		dst = append(dst, m.StartS...)
		dst = append(dst, num...)
		return append(dst, m.EndS...), true
	}
	isRedactable := kind == simpleRedactable
	if needsEscaping(str, safe, isRedactable) {
		return nil, false
	}
	if safe || isRedactable || len(str) == 0 {
		return append(dst, str...), true
	}
	dst = append(dst, m.StartS...)
	dst = append(dst, str...)
	return append(dst, m.EndS...), true
}

// callString returns the result of s.String(), or false if it panics. In that
// case, the general code calls it again and prints the panic.
func callString(s Stringer) (str string, ok bool) {
	defer func() {
		if !ok {
			_ = recover()
		}
	}()
	return s.String(), true
}

// sprintSimpleArg returns what Sprint returns for a single argument if that
// doesn't require a printer. Otherwise, it returns false.
func sprintSimpleArg(arg interface{}) (_ m.RedactableString, ok bool) {
	var buf [64]byte // avoids an allocation for short results
	res, ok := appendSimpleArg(buf[:0], arg)
	return m.RedactableString(res), ok
}

// Append is like Sprint but appends the result to dst.
func Append(dst []byte, a ...interface{}) []byte {
	if len(a) == 1 {
		if res, ok := appendSimpleArg(dst, a[0]); ok {
			return res
		}
	}
	p := newPrinter()
	p.skipSimpleArg = len(a) == 1
	p.doPrint(a)
	dst = append(dst, p.buf.RedactableBytes()...)
	p.free()
	return dst
}

// Appendf is like Sprintf but appends the result to dst.
func Appendf(dst []byte, format string, a ...interface{}) []byte {
	p := newPrinter()
	p.doPrintf(format, a)
	dst = append(dst, p.buf.RedactableBytes()...)
	p.free()
	return dst
}
