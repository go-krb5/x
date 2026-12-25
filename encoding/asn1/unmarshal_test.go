// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.
//
// SPDX-License-Identifier: BSD-3-Clause

package asn1

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseBool(t *testing.T) {
	for i, test := range boolTestData {
		ret, err := parseBool(test.in)
		if (err == nil) != test.ok {
			t.Errorf("#%d: Incorrect error result (did fail? %v, expected: %v)", i, err == nil, test.ok)
		}

		if test.ok && ret != test.out {
			t.Errorf("#%d: Bad result: %v (expected %v)", i, ret, test.out)
		}
	}
}

func TestParseInt64(t *testing.T) {
	testCases := []struct {
		name string
		in   []byte
		ok   bool
		out  int64
	}{
		{"ShouldHandleZero", []byte{0x00}, true, 0},
		{"ShouldHandle127", []byte{0x7f}, true, 127},
		{"ShouldHandle128", []byte{0x00, 0x80}, true, 128},
		{"ShouldHandle256", []byte{0x01, 0x00}, true, 256},
		{"ShouldHandleNegative128", []byte{0x80}, true, -128},
		{"ShouldHandleNegative129", []byte{0xff, 0x7f}, true, -129},
		{"ShouldHandleNegative1", []byte{0xff}, true, -1},
		{"ShouldHandleShouldHandleLargeInt64", []byte{0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, true, -9223372036854775808},
		{"ShouldNotHandleZeroBytesTrailing", []byte{0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, false, 0},
		{"ShouldNotHandleEmptyArray", []byte{}, false, 0},
		{"ShouldNotHandleBERPositiveInt64Leading00", []byte{0x00, 0x7f}, false, 0},
		{"ShouldHandleDERPositiveInteger", []byte{0x7f}, true, 127},
		{"ShouldNotHandleBERNegativeInt64LeadingFF", []byte{0xff, 0xf0}, false, 0},
		{"ShouldHandleDERNegativeInteger", []byte{0xf0}, true, -16},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ret, err := parseInt64(tc.in, false)
			if tc.ok {
				require.NoError(t, err)
				assert.Equal(t, tc.out, ret)
			} else {
				assert.Error(t, err)
			}
		})
	}
}

func TestParseInt64BER(t *testing.T) {
	testCases := []struct {
		name string
		in   []byte
		ok   bool
		out  int64
	}{
		{"ShouldHandleZero", []byte{0x00}, true, 0},
		{"ShouldHandle127", []byte{0x7f}, true, 127},
		{"ShouldHandle128", []byte{0x00, 0x80}, true, 128},
		{"ShouldHandle256", []byte{0x01, 0x00}, true, 256},
		{"ShouldHandleNegative128", []byte{0x80}, true, -128},
		{"ShouldHandleNegative129", []byte{0xff, 0x7f}, true, -129},
		{"ShouldHandleNegative1", []byte{0xff}, true, -1},
		{"ShouldHandleShouldHandleLargeInt64", []byte{0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, true, -9223372036854775808},
		{"ShouldNotHandleZeroBytesTrailing", []byte{0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, false, 0},
		{"ShouldNotHandleEmptyArray", []byte{}, false, 0},
		{"ShouldHandleBERPositiveInt64Leading00", []byte{0x00, 0x7f}, true, 127},
		{"ShouldHandleDERPositiveInt64", []byte{0x7f}, true, 127},
		{"ShouldHandleBERNegativeInt64LeadingFF", []byte{0xff, 0xf0}, true, -16},
		{"ShouldHandleDERNegativeInteger", []byte{0xf0}, true, -16},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ret, err := parseInt64(tc.in, true)
			if tc.ok {
				require.NoError(t, err)
				assert.Equal(t, tc.out, ret)
			} else {
				assert.Error(t, err)
			}
		})
	}
}

func TestParseInt32(t *testing.T) {
	testCases := []struct {
		name string
		in   []byte
		ok   bool
		out  int32
	}{
		{"ShouldHandleZero", []byte{0x00}, true, 0},
		{"ShouldHandle127", []byte{0x7f}, true, 127},
		{"ShouldHandle128", []byte{0x00, 0x80}, true, 128},
		{"ShouldHandle256", []byte{0x01, 0x00}, true, 256},
		{"ShouldHandleNegative128", []byte{0x80}, true, -128},
		{"ShouldHandleNegative129", []byte{0xff, 0x7f}, true, -129},
		{"ShouldHandleNegative1", []byte{0xff}, true, -1},
		{"ShouldHandleNegative2147483648", []byte{0x80, 0x00, 0x00, 0x00}, true, -2147483648},
		{"ShouldNotHandleZeroBytes", []byte{0x80, 0x00, 0x00, 0x00, 0x00}, false, 0},
		{"ShouldNotHandleEmptyBytes", []byte{}, false, 0},
		{"ShouldNotHandleBERInteger", []byte{0x00, 0x7f}, false, 0},
		{"ShouldNotHandleBERNegativeInteger", []byte{0xff, 0xf0}, false, 0},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ret, err := parseInt32(tc.in, false)
			if tc.ok {
				require.NoError(t, err)

				assert.Equal(t, tc.out, ret)
			} else {
				assert.Error(t, err)
			}
		})
	}
}

func TestParseInt32BER(t *testing.T) {
	testCases := []struct {
		name string
		in   []byte
		ok   bool
		out  int32
	}{
		{"ShouldHandleZero", []byte{0x00}, true, 0},
		{"ShouldHandle127", []byte{0x7f}, true, 127},
		{"ShouldHandle128", []byte{0x00, 0x80}, true, 128},
		{"ShouldHandle256", []byte{0x01, 0x00}, true, 256},
		{"ShouldHandleNegative128", []byte{0x80}, true, -128},
		{"ShouldHandleNegative129", []byte{0xff, 0x7f}, true, -129},
		{"ShouldHandleNegative1", []byte{0xff}, true, -1},
		{"ShouldHandleNegative2147483648", []byte{0x80, 0x00, 0x00, 0x00}, true, -2147483648},
		{"ShouldNotHandleZeroBytes", []byte{0x80, 0x00, 0x00, 0x00, 0x00}, false, 0},
		{"ShouldNotHandleEmptyBytes", []byte{}, false, 0},
		{"ShouldNotHandleBERInteger", []byte{0x00, 0x7f}, true, 127},
		{"ShouldNotHandleBERNegativeInteger", []byte{0xff, 0xf0}, true, -16},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ret, err := parseInt32(tc.in, true)
			if tc.ok {
				require.NoError(t, err)

				assert.Equal(t, tc.out, ret)
			} else {
				assert.Error(t, err)
			}
		})
	}
}

func TestParseBigInt(t *testing.T) {
	testCases := []struct {
		name   string
		in     []byte
		ok     bool
		base10 string
	}{
		{"ShouldHandleSmallNegativeInteger", []byte{0xff}, true, "-1"},
		{"ShouldHandleZero", []byte{0x00}, true, "0"},
		{"ShouldHandleOne", []byte{0x01}, true, "1"},
		{"ShouldHandle255", []byte{0x00, 0xff}, true, "255"},
		{"ShouldHandleNegative255", []byte{0xff, 0x00}, true, "-256"},
		{"ShouldHandle256", []byte{0x01, 0x00}, true, "256"},
		{"ShouldNotHandleEmptyByteArray", []byte{}, false, ""},
		{"ShouldNotHandleInvalidBERPositiveInteger", []byte{0x00, 0x7f}, false, ""},
		{"ShouldNotHandleInvalidBERNegativeInteger", []byte{0xff, 0xf0}, false, ""},
		{
			"ShouldHandleActualBigInt",
			[]byte{0xDE, 0xAD, 0xBE, 0xEF, 0xFE, 0xED, 0xFA, 0xCE, 0xBA, 0xAD, 0xF0, 0x0D, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 0x0F, 0xED, 0xCB, 0xA9, 0x87, 0x65, 0x43, 0x21, 0x10, 0xFF, 0xEE, 0xDD}, true,
			"-15071654507544031798546391681896870062528267714731488578382837830474432254243",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ret, err := parseBigInt(tc.in, false)

			if tc.ok {
				require.NoError(t, err)
				require.Equal(t, tc.base10, ret.String())

				e, err := makeBigInt(ret)
				require.NoError(t, err)

				result := make([]byte, e.Len())
				e.Encode(result)

				if !bytes.Equal(result, tc.in) {
					t.Errorf("got %x from marshaling %s, want %x", result, ret, tc.in)
				}
			} else {
				assert.Error(t, err)
			}
		})
	}
}

func TestParseBigIntBER(t *testing.T) {
	testCases := []struct {
		name   string
		in     []byte
		out    []byte
		ok     bool
		base10 string
	}{
		{"ShouldHandleSmallNegativeInteger", []byte{0xff}, nil, true, "-1"},
		{"ShouldHandleZero", []byte{0x00}, nil, true, "0"},
		{"ShouldHandleOne", []byte{0x01}, nil, true, "1"},
		{"ShouldHandle255", []byte{0x00, 0xff}, nil, true, "255"},
		{"ShouldHandleNegative255", []byte{0xff, 0x00}, nil, true, "-256"},
		{"ShouldHandle256", []byte{0x01, 0x00}, nil, true, "256"},
		{"ShouldNotHandleEmptyByteArray", []byte{}, nil, false, ""},
		{"ShouldHandleInvalidBERPositiveInteger", []byte{0x00, 0x7f}, []byte{0x7f}, true, "127"},
		{"ShouldHandleInvalidDERPositiveInteger", []byte{0x7f}, nil, true, "127"},
		{"ShouldHandleInvalidBERNegativeInteger", []byte{0xff, 0xf0}, []byte{0xf0}, true, "-16"},
		{"ShouldHandleInvalidDERNegativeInteger", []byte{0xf0}, nil, true, "-16"},
		{
			"ShouldHandleActualBigInt",
			[]byte{0xDE, 0xAD, 0xBE, 0xEF, 0xFE, 0xED, 0xFA, 0xCE, 0xBA, 0xAD, 0xF0, 0x0D, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 0x0F, 0xED, 0xCB, 0xA9, 0x87, 0x65, 0x43, 0x21, 0x10, 0xFF, 0xEE, 0xDD},
			nil,
			true,
			"-15071654507544031798546391681896870062528267714731488578382837830474432254243",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ret, err := parseBigInt(tc.in, true)

			if tc.ok {
				require.NoError(t, err)
				require.Equal(t, tc.base10, ret.String())

				e, err := makeBigInt(ret)
				require.NoError(t, err)

				result := make([]byte, e.Len())
				e.Encode(result)

				expected := tc.out
				if expected == nil {
					expected = tc.in
				}

				assert.Equal(t, expected, result)
			} else {
				assert.Error(t, err)
			}
		})
	}
}

func TestBitString(t *testing.T) {
	for i, test := range bitStringTestData {
		ret, err := parseBitString(test.in)
		if (err == nil) != test.ok {
			t.Errorf("#%d: Incorrect error result (did fail? %v, expected: %v)", i, err == nil, test.ok)
		}

		if err == nil {
			if test.bitLength != ret.BitLength || !bytes.Equal(ret.Bytes, test.out) {
				t.Errorf("#%d: Bad result: %v (expected %v %v)", i, ret, test.out, test.bitLength)
			}
		}
	}
}

func TestBitStringAt(t *testing.T) {
	bs := BitString{[]byte{0x82, 0x40}, 16}
	if bs.At(0) != 1 {
		t.Error("#1: Failed")
	}

	if bs.At(1) != 0 {
		t.Error("#2: Failed")
	}

	if bs.At(6) != 1 {
		t.Error("#3: Failed")
	}

	if bs.At(9) != 1 {
		t.Error("#4: Failed")
	}

	if bs.At(-1) != 0 {
		t.Error("#5: Failed")
	}

	if bs.At(17) != 0 {
		t.Error("#6: Failed")
	}
}

func TestBitStringRightAlign(t *testing.T) {
	for i, test := range bitStringRightAlignTests {
		bs := BitString{test.in, test.inlen}

		out := bs.RightAlign()
		if !bytes.Equal(out, test.out) {
			t.Errorf("#%d got: %x want: %x", i, out, test.out)
		}
	}
}

func TestObjectIdentifier(t *testing.T) {
	for i, test := range objectIdentifierTestData {
		ret, err := parseObjectIdentifier(test.in)
		if (err == nil) != test.ok {
			t.Errorf("#%d: Incorrect error result (did fail? %v, expected: %v)", i, err == nil, test.ok)
		}

		if err == nil {
			if !reflect.DeepEqual(test.out, ret) {
				t.Errorf("#%d: Bad result: %v (expected %v)", i, ret, test.out)
			}
		}
	}

	if s := ObjectIdentifier([]int{1, 2, 3, 4}).String(); s != "1.2.3.4" {
		t.Errorf("bad ObjectIdentifier.String(). Got %s, want 1.2.3.4", s)
	}
}

func TestUTCTime(t *testing.T) {
	for i, test := range utcTestData {
		ret, err := parseUTCTime([]byte(test.in))
		if err != nil {
			if test.ok {
				t.Errorf("#%d: parseUTCTime(%q) = error %v", i, test.in, err)
			}

			continue
		}

		if !test.ok {
			t.Errorf("#%d: parseUTCTime(%q) succeeded, should have failed", i, test.in)
			continue
		}

		const format = "Jan _2 15:04:05 -0700 2006" // ignore zone name, just offset.

		have := ret.Format(format)

		want := test.out.Format(format)
		if have != want {
			t.Errorf("#%d: parseUTCTime(%q) = %s, want %s", i, test.in, have, want)
		}
	}
}

func TestGeneralizedTime(t *testing.T) {
	for i, test := range generalizedTimeTestData {
		ret, err := parseGeneralizedTime([]byte(test.in))
		if (err == nil) != test.ok {
			t.Errorf("#%d: Incorrect error result (did fail? %v, expected: %v)", i, err == nil, test.ok)
		}

		if err == nil {
			if !reflect.DeepEqual(test.out, ret) {
				t.Errorf("#%d: Bad result: %q → %v (expected %v)", i, test.in, ret, test.out)
			}
		}
	}
}

func TestParseTagAndLength(t *testing.T) {
	for i, test := range tagAndLengthData {
		tagAndLength, _, err := parseTagAndLength(test.in, 0)
		if (err == nil) != test.ok {
			t.Errorf("#%d: Incorrect error result (did pass? %v, expected: %v)", i, err == nil, test.ok)
		}

		if err == nil && !reflect.DeepEqual(test.out, tagAndLength) {
			t.Errorf("#%d: Bad result: %v (expected %v)", i, tagAndLength, test.out)
		}
	}
}

func TestParseFieldParameters(t *testing.T) {
	for i, test := range parseFieldParametersTestData {
		f := parseFieldParameters(test.in)
		if !reflect.DeepEqual(f, test.out) {
			t.Errorf("#%d: Bad result: %v (expected %v)", i, f, test.out)
		}
	}
}

func TestUnmarshal(t *testing.T) {
	for i, test := range unmarshalTestData {
		pv := reflect.New(reflect.TypeOf(test.out).Elem())
		val := pv.Interface()

		_, err := Unmarshal(test.in, val)
		if err != nil {
			t.Errorf("Unmarshal failed at index %d %v", i, err)
		}

		if !reflect.DeepEqual(val, test.out) {
			t.Errorf("#%d:\nhave %#v\nwant %#v", i, val, test.out)
		}
	}
}

func TestUnmarshalWithNilOrNonPointer(t *testing.T) {
	tests := []struct {
		b    []byte
		v    any
		want string
	}{
		{b: []byte{0x05, 0x00}, v: nil, want: "asn1: Unmarshal recipient value is nil"},
		{b: []byte{0x05, 0x00}, v: RawValue{}, want: "asn1: Unmarshal recipient value is non-pointer asn1.RawValue"},
		{b: []byte{0x05, 0x00}, v: (*RawValue)(nil), want: "asn1: Unmarshal recipient value is nil *asn1.RawValue"},
	}

	for _, test := range tests {
		_, err := Unmarshal(test.b, test.v)
		if err == nil {
			t.Errorf("Unmarshal expecting error, got nil")
			continue
		}

		if g, w := err.Error(), test.want; g != w {
			t.Errorf("InvalidUnmarshalError mismatch\nGot:  %q\nWant: %q", g, w)
		}
	}
}

func TestCertificate(t *testing.T) {
	// This is a minimal, self-signed certificate that should parse correctly.
	var cert Certificate
	if _, err := Unmarshal(derEncodedSelfSignedCertBytes, &cert); err != nil {
		t.Errorf("Unmarshal failed: %v", err)
	}

	if !reflect.DeepEqual(cert, derEncodedSelfSignedCert) {
		t.Errorf("Bad result:\ngot: %+v\nwant: %+v", cert, derEncodedSelfSignedCert)
	}
}

func TestCertificateWithNUL(t *testing.T) {
	// This is the paypal NUL-hack certificate. It should fail to parse because
	// NUL isn't a permitted character in a PrintableString.
	var cert Certificate
	if _, err := Unmarshal(derEncodedPaypalNULCertBytes, &cert); err == nil {
		t.Error("Unmarshal succeeded, should not have")
	}
}

func TestRawStructs(t *testing.T) {
	var s rawStructTest

	input := []byte{0x30, 0x03, 0x02, 0x01, 0x50}

	rest, err := Unmarshal(input, &s)
	if len(rest) != 0 {
		t.Errorf("incomplete parse: %x", rest)
		return
	}

	if err != nil {
		t.Error(err)
		return
	}

	if s.A != 0x50 {
		t.Errorf("bad value for A: got %d want %d", s.A, 0x50)
	}

	if !bytes.Equal([]byte(s.Raw), input) {
		t.Errorf("bad value for Raw: got %x want %x", s.Raw, input)
	}
}

func TestObjectIdentifierEqual(t *testing.T) {
	for _, o := range oiEqualTests {
		if s := o.first.Equal(o.second); s != o.same {
			t.Errorf("ObjectIdentifier.Equal: got: %t want: %t", s, o.same)
		}
	}
}

func TestStringSlice(t *testing.T) {
	for _, test := range stringSliceTestData {
		bs, err := Marshal(test)
		if err != nil {
			t.Error(err)
		}

		var res []string

		_, err = Unmarshal(bs, &res)
		if err != nil {
			t.Error(err)
		}

		if fmt.Sprintf("%v", res) != fmt.Sprintf("%v", test) {
			t.Errorf("incorrect marshal/unmarshal; %v != %v", res, test)
		}
	}
}

func TestExplicitTaggedTime(t *testing.T) {
	// Test that a time.Time will match either tagUTCTime or
	// tagGeneralizedTime.
	for i, test := range explicitTaggedTimeTestData {
		var got explicitTaggedTimeTest

		_, err := Unmarshal(test.in, &got)
		if err != nil {
			t.Errorf("Unmarshal failed at index %d %v", i, err)
		}

		if !got.Time.Equal(test.out.Time) {
			t.Errorf("#%d: got %v, want %v", i, got.Time, test.out.Time)
		}
	}
}

func TestImplicitTaggedTime(t *testing.T) {
	// An implicitly tagged time value, that happens to have an implicit
	// tag equal to a GENERALIZEDTIME, should still be parsed as a UTCTime.
	// (There's no "timeType" in fieldParameters to determine what type of
	// time should be expected when implicitly tagged.)
	der := []byte{0x30, 0x0f, 0x80 | 24, 0xd, '9', '1', '0', '5', '0', '6', '1', '6', '4', '5', '4', '0', 'Z'}

	var result implicitTaggedTimeTest
	if _, err := Unmarshal(der, &result); err != nil {
		t.Fatalf("Error while parsing: %s", err)
	}

	if expected := time.Date(1991, 05, 06, 16, 45, 40, 0, time.UTC); !result.Time.Equal(expected) {
		t.Errorf("Wrong result. Got %v, want %v", result.Time, expected)
	}
}

func TestTruncatedExplicitTag(t *testing.T) {
	// This crashed Unmarshal in the past. See #11154.
	der := []byte{
		0x30, // SEQUENCE.
		0x02, // two bytes long.
		0xa0, // context-specific, tag 0.
		0x30, // 48 bytes long.
	}

	var result truncatedExplicitTagTest
	if _, err := Unmarshal(der, &result); err == nil {
		t.Error("Unmarshal returned without error")
	}
}

func TestUnmarshalInvalidUTF8(t *testing.T) {
	data := []byte("0\x05\f\x03a\xc9c")

	var result invalidUTF8Test

	_, err := Unmarshal(data, &result)

	const expectedSubstring = "UTF"
	if err == nil {
		t.Fatal("Successfully unmarshaled invalid UTF-8 data")
	} else if !strings.Contains(err.Error(), expectedSubstring) {
		t.Fatalf("Expected error to mention %q but error was %q", expectedSubstring, err.Error())
	}
}

func TestMarshalNilValue(t *testing.T) {
	nilValueTestData := []any{
		nil,
		struct{ V any }{},
	}
	for i, test := range nilValueTestData {
		if _, err := Marshal(test); err == nil {
			t.Fatalf("#%d: successfully marshaled nil value", i)
		}
	}
}

func TestUnexportedStructField(t *testing.T) {
	want := StructuralError{"struct contains unexported fields"}

	_, err := Marshal(unexported{X: 5, y: 1})
	if err != want {
		t.Errorf("got %v, want %v", err, want)
	}

	bs, err := Marshal(exported{X: 5, Y: 1})
	if err != nil {
		t.Fatal(err)
	}

	var u unexported

	_, err = Unmarshal(bs, &u)
	if err != want {
		t.Errorf("got %v, want %v", err, want)
	}
}

func TestNull(t *testing.T) {
	marshaled, err := Marshal(NullRawValue)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(NullBytes, marshaled) {
		t.Errorf("Expected Marshal of NullRawValue to yield %x, got %x", NullBytes, marshaled)
	}

	unmarshaled := RawValue{}
	if _, err := Unmarshal(NullBytes, &unmarshaled); err != nil {
		t.Fatal(err)
	}

	unmarshaled.FullBytes = NullRawValue.FullBytes
	if len(unmarshaled.Bytes) == 0 {
		// DeepEqual considers a nil slice and an empty slice to be different.
		unmarshaled.Bytes = NullRawValue.Bytes
	}

	if !reflect.DeepEqual(NullRawValue, unmarshaled) {
		t.Errorf("Expected Unmarshal of NullBytes to yield %v, got %v", NullRawValue, unmarshaled)
	}
}

func TestExplicitTagRawValueStruct(t *testing.T) {
	type foo struct {
		A RawValue `asn1:"optional,explicit,tag:5"`
		B []byte   `asn1:"optional,explicit,tag:6"`
	}

	before := foo{B: []byte{1, 2, 3}}

	derBytes, err := Marshal(before)
	if err != nil {
		t.Fatal(err)
	}

	var after foo
	if rest, err := Unmarshal(derBytes, &after); err != nil || len(rest) != 0 {
		t.Fatal(err)
	}

	got := fmt.Sprintf("%#v", after)

	want := fmt.Sprintf("%#v", before)
	if got != want {
		t.Errorf("got %s, want %s (DER: %x)", got, want, derBytes)
	}
}

func TestTaggedRawValue(t *testing.T) {
	type taggedRawValue struct {
		A RawValue `asn1:"tag:5"`
	}

	type untaggedRawValue struct {
		A RawValue
	}

	const (
		isCompound = 0x20
		tag        = 5
	)

	tests := []struct {
		shouldMatch bool
		derBytes    []byte
	}{
		{false, []byte{0x30, 3, TagInteger, 1, 1}},
		{true, []byte{0x30, 3, (ClassContextSpecific << 6) | tag, 1, 1}},
		{true, []byte{0x30, 3, (ClassContextSpecific << 6) | tag | isCompound, 1, 1}},
		{false, []byte{0x30, 3, (ClassApplication << 6) | tag | isCompound, 1, 1}},
		{false, []byte{0x30, 3, (ClassPrivate << 6) | tag | isCompound, 1, 1}},
	}

	for i, test := range tests {
		var tagged taggedRawValue
		if _, err := Unmarshal(test.derBytes, &tagged); (err == nil) != test.shouldMatch {
			t.Errorf("#%d: unexpected result parsing %x: %s", i, test.derBytes, err)
		}

		// An untagged RawValue should accept anything.
		var untagged untaggedRawValue
		if _, err := Unmarshal(test.derBytes, &untagged); err != nil {
			t.Errorf("#%d: unexpected failure parsing %x with untagged RawValue: %s", i, test.derBytes, err)
		}
	}
}

func TestBMPString(t *testing.T) {
	for _, test := range bmpStringTests {
		t.Run(test.name, func(t *testing.T) {
			encoded, err := hex.DecodeString(test.encodedHex)
			if err != nil {
				t.Fatalf("failed to decode from hex string: %s", err)
			}

			decoded, err := parseBMPString(encoded)

			if err != nil && !test.invalid {
				t.Errorf("parseBMPString failed: %s", err)
			} else if test.invalid && err == nil {
				t.Error("parseBMPString didn't fail as expected")
			}

			if decoded != test.decoded {
				t.Errorf("parseBMPString(%q): got %q, want %q", encoded, decoded, test.decoded)
			}
		})
	}
}

func TestNonMinimalEncodedOID(t *testing.T) {
	h, err := hex.DecodeString("060a2a80864886f70d01010b")
	if err != nil {
		t.Fatalf("failed to decode from hex string: %s", err)
	}

	var oid ObjectIdentifier

	_, err = Unmarshal(h, &oid)
	if err == nil {
		t.Fatalf("accepted non-minimally encoded oid")
	}
}

func BenchmarkObjectIdentifierString(b *testing.B) {
	oidPublicKeyRSA := ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	for i := 0; i < b.N; i++ {
		_ = oidPublicKeyRSA.String()
	}
}

func TestImplicitTypeRoundtrip(t *testing.T) {
	type tagged struct {
		IA5         string    `asn1:"tag:1,ia5"`
		Printable   string    `asn1:"tag:2,printable"`
		UTF8        string    `asn1:"tag:3,utf8"`
		Numeric     string    `asn1:"tag:4,numeric"`
		UTC         time.Time `asn1:"tag:5,utc"`
		Generalized time.Time `asn1:"tag:6,generalized"`
	}

	a := tagged{
		IA5:         "ia5",
		Printable:   "printable",
		UTF8:        "utf8",
		Numeric:     "123 456",
		UTC:         time.Now().UTC().Truncate(time.Second),
		Generalized: time.Now().UTC().Truncate(time.Second),
	}

	enc, err := Marshal(a)
	if err != nil {
		t.Fatalf("Marshal failed: %s", err)
	}

	var b tagged
	if _, err := Unmarshal(enc, &b); err != nil {
		t.Fatalf("Unmarshal failed: %s", err)
	}

	if !reflect.DeepEqual(a, b) {
		t.Fatalf("Unexpected diff after roundtripping struct\na: %#v\nb: %#v", a, b)
	}
}

func TestParsingMemoryConsumption(t *testing.T) {
	// Craft a syntatically valid, but empty, ~10 MB DER bomb. A successful
	// unmarshal of this bomb should yield ~280 MB. However, the parsing should
	// fail due to the empty content; and, in such cases, we want to make sure
	// that we do not unnecessarily allocate memories.
	derBomb := make([]byte, 10_000_000)
	for i := range derBomb {
		derBomb[i] = 0x30
	}

	derBomb = append([]byte{0x30, 0x83, 0x98, 0x96, 0x80}, derBomb...)

	var m runtime.MemStats

	runtime.GC()
	runtime.ReadMemStats(&m)
	memBefore := m.TotalAlloc

	var out []struct {
		Id       []int
		Critical bool `asn1:"optional"`
		Value    []byte
	}

	_, err := Unmarshal(derBomb, &out)
	if !errors.As(err, &SyntaxError{}) {
		t.Fatalf("Incorrect error result: want (%v), but got (%v) instead", &SyntaxError{}, err)
	}

	runtime.ReadMemStats(&m)
	memDiff := m.TotalAlloc - memBefore

	// Ensure that the memory allocated does not exceed 10<<21 (~20 MB) when
	// the parsing fails.
	if memDiff > 10<<21 {
		t.Errorf("Too much memory allocated while parsing DER: %v MiB", memDiff/1024/1024)
	}
}

// An explicit tag's declared length must be honoured: it cannot claim more than
// the buffer holds, and the element inside it cannot run past it.
func TestExplicitTagLengthMustContainInnerElement(t *testing.T) {
	// 76 05 30 03 02 01 2a
	// ^^ ^^ application 22, constructed, length 5
	//       ^^ ^^ SEQUENCE, length 3
	//             ^^ ^^ ^^ INTEGER 42
	const params = "application,explicit,tag:22"

	tests := []struct {
		name string
		der  []byte
		ok   bool
	}{
		{
			name: "well formed",
			der:  []byte{0x76, 0x05, 0x30, 0x03, 0x02, 0x01, 0x2a},
			ok:   true,
		},
		{
			name: "outer length exceeds buffer",
			der:  []byte{0x76, 0x09, 0x30, 0x03, 0x02, 0x01, 0x2a},
		},
		{
			name: "outer length stops short of inner element",
			der:  []byte{0x76, 0x03, 0x30, 0x03, 0x02, 0x01, 0x2a},
		},
		{
			// Accepted on purpose. An explicit tag whose body holds more than
			// the one element being parsed is how RFC 2743 GSSAPI tokens are
			// read: the caller unmarshals the leading OID and walks the rest.
			name: "outer length reaches past inner element",
			der:  []byte{0x76, 0x06, 0x30, 0x03, 0x02, 0x01, 0x2a, 0x00},
			ok:   true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var out explicitTagLengthTest

			_, err := UnmarshalWithParams(test.der, &out, params)
			switch {
			case test.ok && err != nil:
				t.Errorf("UnmarshalWithParams(% x) = %v, want success", test.der, err)
			case !test.ok && err == nil:
				t.Errorf("UnmarshalWithParams(% x) succeeded (A=%d), want error", test.der, out.A)
			}
		})
	}
}

// The long-form case is the one that shows up on the wire: a KRB_CRED embedded
// in an authenticator checksum carries a two-octet outer length, and flipping
// bits in it must not go unnoticed.
func TestExplicitTagLongFormLengthMustContainInnerElement(t *testing.T) {
	const params = "application,explicit,tag:22"

	type payload struct {
		A int
		B []byte
	}

	der, err := MarshalWithParams(payload{A: 42, B: make([]byte, 200)}, params)
	if err != nil {
		t.Fatal(err)
	}

	if der[1] != 0x81 {
		t.Fatalf("expected a one-octet long-form length, got header % x", der[:4])
	}

	for _, mutation := range []struct {
		name   string
		length byte
	}{
		{name: "overstated", length: 0xff},
		{name: "understated", length: 0x90},
	} {
		t.Run(mutation.name, func(t *testing.T) {
			corrupt := bytes.Clone(der)
			corrupt[2] = mutation.length

			var out payload
			if _, err := UnmarshalWithParams(corrupt, &out, params); err == nil {
				t.Errorf("UnmarshalWithParams accepted outer length %#02x over a %d byte element (A=%d, len(B)=%d)",
					mutation.length, der[2], out.A, len(out.B))
			}
		})
	}
}

// A GSSAPI InitialContextToken (RFC 2743 §3.1) is an [APPLICATION 0] IMPLICIT
// SEQUENCE holding a mech OID followed by an inner token. Callers read it by
// unmarshalling the OID with explicit parameters and walking the returned rest,
// which means the explicit tag's body outlasts the element being parsed. The
// containment check must leave that intact.
func TestExplicitTagLeavesTrailingBodyInRest(t *testing.T) {
	innerToken := []byte{0x01, 0x00, 0xde, 0xad, 0xbe, 0xef}

	oid, err := Marshal(ObjectIdentifier{1, 2, 840, 113554, 1, 2, 2})
	if err != nil {
		t.Fatal(err)
	}

	body := append(bytes.Clone(oid), innerToken...)
	token := append([]byte{0x60, byte(len(body))}, body...) //nolint:gosec // The value is known to be in range or is truncated on purpose.

	var got ObjectIdentifier

	rest, err := UnmarshalWithParams(token, &got, "application,explicit,tag:0")
	if err != nil {
		t.Fatalf("UnmarshalWithParams(% x) = %v, want success", token, err)
	}

	if !got.Equal(ObjectIdentifier{1, 2, 840, 113554, 1, 2, 2}) {
		t.Errorf("got OID %v, want the KRB5 mech OID", got)
	}

	if !bytes.Equal(rest, innerToken) {
		t.Errorf("got rest % x, want % x", rest, innerToken)
	}
}

type boolTest struct {
	in  []byte
	ok  bool
	out bool
}

type bitStringTest struct {
	in        []byte
	ok        bool
	out       []byte
	bitLength int
}

type bitStringRightAlignTest struct {
	in    []byte
	inlen int
	out   []byte
}

type objectIdentifierTest struct {
	in  []byte
	ok  bool
	out ObjectIdentifier // has base type[]int.
}

type timeTest struct {
	in  string
	ok  bool
	out time.Time
}

type tagAndLengthTest struct {
	in  []byte
	ok  bool
	out tagAndLength
}

type parseFieldParametersTest struct {
	in  string
	out fieldParameters
}

func newInt(n int) *int { return &n }

func newInt64(n int64) *int64 { return &n }

func newString(s string) *string { return &s }

func newBool(b bool) *bool { return &b }

type TestObjectIdentifierStruct struct {
	OID ObjectIdentifier
}

type TestContextSpecificTags struct {
	A int `asn1:"tag:1"`
}

type TestContextSpecificTags2 struct {
	A int `asn1:"explicit,tag:1"`
	B int
}

type TestContextSpecificTags3 struct {
	S string `asn1:"tag:1,utf8"`
}

type TestElementsAfterString struct {
	S    string
	A, B int
}

type TestBigInt struct {
	X *big.Int
}

type TestSet struct {
	Ints []int `asn1:"set"`
}

type Certificate struct {
	TBSCertificate     TBSCertificate
	SignatureAlgorithm AlgorithmIdentifier
	SignatureValue     BitString
}

type TBSCertificate struct {
	Version            int `asn1:"optional,explicit,default:0,tag:0"`
	SerialNumber       RawValue
	SignatureAlgorithm AlgorithmIdentifier
	Issuer             RDNSequence
	Validity           Validity
	Subject            RDNSequence
	PublicKey          PublicKeyInfo
}

type AlgorithmIdentifier struct {
	Algorithm ObjectIdentifier
}

type RDNSequence []RelativeDistinguishedNameSET

type RelativeDistinguishedNameSET []AttributeTypeAndValue

type AttributeTypeAndValue struct {
	Type  ObjectIdentifier
	Value any
}

type Validity struct {
	NotBefore, NotAfter time.Time
}

type PublicKeyInfo struct {
	Algorithm AlgorithmIdentifier
	PublicKey BitString
}

type rawStructTest struct {
	Raw RawContent
	A   int
}

type oiEqualTest struct {
	first  ObjectIdentifier
	second ObjectIdentifier
	same   bool
}

type explicitTaggedTimeTest struct {
	Time time.Time `asn1:"explicit,tag:0"`
}

type implicitTaggedTimeTest struct {
	Time time.Time `asn1:"tag:24"`
}

type truncatedExplicitTagTest struct {
	Test int `asn1:"explicit,tag:0"`
}

type invalidUTF8Test struct {
	Str string `asn1:"utf8"`
}

type unexported struct {
	X int
	y int
}

type exported struct {
	X int
	Y int
}

type explicitTagLengthTest struct {
	A int
}
