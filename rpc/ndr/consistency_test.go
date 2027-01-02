// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package ndr

import (
	"bytes"
	"encoding/hex"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecodeConsistencyChecks(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		target   any
		expected any
		err      string
	}{
		// MS-RPCE Section 3.1.1.5.3.2.1.1.
		{"MaximumCount", "09000000" + "04000200" + "01000000" + "05000000", new(countedArray),
			&countedArray{9, []uint32{5}}, "maximum count 1 is not the 9 that N gives"},
		// MS-RPCE Section 3.1.1.5.3.2.1.7.
		{"Offset", "04000200" + "02000000" + "01000000" + "01000000" + "05000000", new(varyingArray),
			&varyingArray{[]uint32{0, 5}}, "array offset 1 is not zero"},
		// MS-RPCE Section 3.1.1.5.3.2.1.8.
		{"ActualCount", "0200" + "0800" + "04000200" + "04000000" + "00000000" + "02000000" + "61006200", new(countedString),
			&countedString{2, 8, "ab"}, "actual count 2 is not the 1 that Length/2 gives"},
		// MS-RPCE Section 3.1.1.5.3.2.1.10.
		{"MaximumCountOfString", "0400" + "0600" + "04000200" + "02000000" + "00000000" + "02000000" + "61006200", new(countedString),
			&countedString{4, 6, "ab"}, "maximum count 2 is not the 3 that MaximumLength/2 gives"},
		// MS-RPCE Section 3.1.1.5.3.2.1.11.
		{"UnionDiscriminant", "01000000" + "02000000" + "01000000", new(testUnionNonEncapsulated),
			&testUnionNonEncapsulated{Tag: 2, Value2: 1}, "union discriminant 2 of testUnionNonEncapsulated is not the 1 that selects it"},
		// MS-RPCE Section 3.1.1.5.3.2.2.4.
		{"Range", "0b000000", new(limited), &limited{11}, "value 11 is not in the range 1 to 10"},
		{"RangeBelow", "00000000", new(limited), &limited{0}, "value 0 is not in the range 1 to 10"},
		// MS-RPCE Section 3.1.1.5.3.3.1.2.
		{"Null", "09000000" + "00000000", new(countedArray), &countedArray{9, nil}, "pointer is NULL but N gives a count of 9"},
		{"NegativeCount", "ffffffff" + "04000200" + "01000000" + "05000000", new(signedArray),
			&signedArray{-1, []uint32{5}}, "N is negative"},
		{"ActualCountOfStrings", "01000000" + "02000000" + "00000000" + "01000000" + "02000000" + "00000000" + "02000000" + "61006200", new(countedStrings),
			&countedStrings{2, []string{"ab"}}, "actual count 1 is not the 2 that N gives"},
		{"ActualCountOfStringsAtPointer", "02000000" + "04000200" + "01000000" + "00000000" + "01000000" + "02000000" + "00000000" + "02000000" + "61006200", new(countedStringsAtPointer),
			&countedStringsAtPointer{2, []string{"ab"}}, "actual count 1 is not the 2 that N gives"},
		{"MaximumCountAtPointer", "04000200" + "08000200" + "09000000" + "01000000" + "05000000", new(pointerCountedArray),
			&pointerCountedArray{9, []uint32{5}}, "maximum count 1 is not the 9 that N gives"},
		{"MaximumCountAtPointerAfterArray", "01000000" + "04000200" + "05000000" + "09000000", new(pointerCountedInlineArray),
			&pointerCountedInlineArray{9, []uint32{5}}, "maximum count 1 is not the 9 that N gives"},
		{"ActualCountAtPointer", "04000200" + "08000200" + "09000000" + "01000000" + "00000000" + "01000000" + "61000000", new(pointerCountedString),
			&pointerCountedString{9, "a"}, "actual count 1 is not the 9 that N gives"},
		{"NullWithCountAtPointer", "04000200" + "00000000" + "09000000", new(pointerCountedArray),
			&pointerCountedArray{9, nil}, "pointer is NULL but N gives a count of 9"},
		{"NullCount", "00000000" + "04000200" + "01000000" + "05000000", new(pointerCountedArray),
			&pointerCountedArray{0, []uint32{5}}, "maximum count 1 is not the 0 that N gives"},
		{"RangeAtPointer", "04000200" + "0b000000", new(pointerLimited), &pointerLimited{11}, "value 11 is not in the range 1 to 10"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			body := "00000200" + tc.have
			body += strings.Repeat("0", (16-len(body)%16)%16)

			b, err := hex.DecodeString("01100800cccccccc" + hexUint32(uint32(len(body)/2)) + "00000000" + body) //nolint:gosec // The length of a test case.
			require.NoError(t, err)
			require.ErrorContains(t, NewDecoder(bytes.NewReader(b)).Decode(tc.target), tc.err)

			actual := reflect.New(reflect.TypeOf(tc.target).Elem()).Interface()
			dec := NewDecoder(bytes.NewReader(b))
			dec.SkipConsistencyChecks = true
			require.NoError(t, dec.Decode(actual))
			assert.Equal(t, tc.expected, actual)
		})
	}
}

func TestDecodeConsistencyChecksShouldUseDecodedValues(t *testing.T) {
	testCases := []struct {
		name   string
		have   any
		target any
	}{
		{"Array", &pointerCountedArray{2, []uint32{5, 6}}, &pointerCountedArray{9, nil}},
		{"NullArray", &pointerCountedArray{0, nil}, &pointerCountedArray{9, []uint32{5}}},
		{"InlineArray", &pointerCountedInlineArray{2, []uint32{5, 6}}, &pointerCountedInlineArray{9, nil}},
		{"String", &pointerCountedString{2, "ab"}, &pointerCountedString{9, ""}},
		{"Range", &pointerLimited{5}, &pointerLimited{11}},
		{"StringWithNULInLength", &countedString{4, 4, "a\x00"}, new(countedString)},
		{"TerminatedString", &countedTerminatedString{2, "a"}, new(countedTerminatedString)},
		{"SeveralStructures", &pointerCountedArrays{[2]pointerCountedArray{{1, []uint32{5}}, {2, []uint32{6, 7}}}}, new(pointerCountedArrays)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := Marshal(tc.have)
			require.NoError(t, err)
			require.NoError(t, NewDecoder(bytes.NewReader(b)).Decode(tc.target))
			assert.Equal(t, tc.have, tc.target)
		})
	}
}

func TestDecodeNullPointerShouldHaveNoRange(t *testing.T) {
	b, err := hex.DecodeString("01100800cccccccc" + "08000000" + "00000000" + "00000200" + "00000000")
	require.NoError(t, err)

	have := &pointerLimited{5}

	require.NoError(t, NewDecoder(bytes.NewReader(b)).Decode(have))
	assert.Equal(t, &pointerLimited{}, have)
}

func TestEncodeConsistencyChecks(t *testing.T) {
	testCases := []struct {
		name     string
		have     any
		expected string
	}{
		{"Array", &countedArray{1, []uint32{5}}, ""},
		{"NullArray", &countedArray{0, nil}, ""},
		{"String", &countedString{4, 4, "ab"}, ""},
		{"StringWithSpareCapacity", &countedString{4, 10, "ab"}, ""},
		{"Range", &limited{10}, ""},
		{"UnselectedArrayWithNegativeCount", &signedUnion{Tag: -1, A: 5}, ""},
		{"SelectedArray", &signedUnion{Tag: 1, B: []uint32{5}}, ""},
		{"SelectedArrayCount", &signedUnion{Tag: 2, B: []uint32{5}}, "Tag gives a maximum count of 2 but there are 1 elements"},
		{"ArrayCount", &countedArray{2, []uint32{5}}, "N gives a maximum count of 2 but there are 1 elements"},
		{"NullArrayCount", &countedArray{2, nil}, "N gives a count of 2 but there are no elements"},
		{"StringTooLong", &countedString{4, 2, "ab"}, "MaximumLength/2 gives a maximum count of 1 but there are 2 elements"},
		{"StringLength", &countedString{2, 4, "ab"}, "Length/2 gives an actual count of 1 but there are 2 elements"},
		// C706 Section 14.3.3.4.
		{"LargestArrayCount", &longCountedArray{math.MaxUint32, []uint32{5}}, ""},
		{"ArrayCountTooLarge", &longCountedArray{math.MaxUint32 + 1, []uint32{5}}, "N gives a maximum count of 4294967296 but it can be at most 4294967295"},
		{"ArrayCountWraps", &longCountedArray{math.MaxUint32 + 2, []uint32{5}}, "N gives a maximum count of 4294967297 but it can be at most 4294967295"},
		// C706 Section 14.3.4.2.
		{"LargestStringCount", &longCountedString{math.MaxUint32, "ab"}, ""},
		{"StringCountTooLarge", &longCountedString{math.MaxUint32 + 1, "ab"}, "N gives a maximum count of 4294967296 but it can be at most 4294967295"},
		{"StringCountWraps", &longCountedString{math.MaxUint32 + 3, "ab"}, "N gives a maximum count of 4294967298 but it can be at most 4294967295"},
		{"AboveRange", &limited{11}, "value 11 is not in the range 1 to 10"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := Marshal(tc.have)
			if tc.expected != "" {
				require.ErrorContains(t, err, tc.expected)

				return
			}

			require.NoError(t, err)

			actual := reflect.New(reflect.TypeOf(tc.have).Elem()).Interface()
			require.NoError(t, NewDecoder(bytes.NewReader(b)).Decode(actual))
			assert.Equal(t, tc.have, actual)
		})
	}
}

func TestInvalidConsistencyTags(t *testing.T) {
	testCases := []struct {
		name     string
		have     any
		expected string
	}{
		{"LaterField", &struct {
			S []uint32 `ndr:"pointer,conformant,size_is:N"`
			N uint32
		}{}, "is not an earlier field"},
		{"NotAnInteger", &struct {
			N string `ndr:"pointer,conformant,varying"`
			S []byte `ndr:"pointer,conformant,size_is:N"`
		}{}, "N is not an integer"},
		{"Negative", &struct {
			N int32
			S []uint32 `ndr:"conformant,size_is:N"`
		}{N: -1}, "N is negative"},
		{"Divisor", &struct {
			N uint32
			S []uint32 `ndr:"conformant,size_is:N/0"`
		}{}, "is not a divisor"},
		{"Dimensions", &struct {
			N uint32
			S [][]uint32 `ndr:"conformant,size_is:N"`
		}{}, "is not supported for a multi-dimensional array"},
		{"RangeOfString", &struct {
			S string `ndr:"conformant,varying,range:1:2"`
		}{}, "requires an integer field"},
		{"RangeBounds", &struct {
			N uint32 `ndr:"range:1"`
		}{}, "invalid range"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Marshal(tc.have)
			require.ErrorContains(t, err, tc.expected)
		})
	}
}

type countedArray struct {
	N uint32
	S []uint32 `ndr:"pointer,conformant,size_is:N"`
}

type varyingArray struct {
	S []uint32 `ndr:"pointer,conformant,varying"`
}

type countedString struct {
	Length        uint16
	MaximumLength uint16
	S             string `ndr:"pointer,conformant,varying,size_is:MaximumLength/2,length_is:Length/2"`
}

type countedTerminatedString struct {
	N uint32
	S string `ndr:"pointer,conformant,varying,nullterminated,length_is:N"`
}

type longCountedArray struct {
	N uint64
	S []uint32 `ndr:"pointer,conformant,varying,size_is:N"`
}

type longCountedString struct {
	N uint64
	S string `ndr:"pointer,conformant,varying,size_is:N"`
}

type signedArray struct {
	N int32
	S []uint32 `ndr:"pointer,conformant,size_is:N"`
}

type countedStrings struct {
	N uint32
	S []string `ndr:"conformant,varying,length_is:N"`
}

type countedStringsAtPointer struct {
	N uint32
	S []string `ndr:"pointer,conformant,varying,length_is:N"`
}

type pointerCountedArray struct {
	N uint32   `ndr:"pointer"`
	S []uint32 `ndr:"pointer,conformant,size_is:N"`
}

type pointerCountedArrays struct {
	S [2]pointerCountedArray
}

type pointerCountedInlineArray struct {
	N uint32   `ndr:"pointer"`
	S []uint32 `ndr:"conformant,size_is:N"`
}

type pointerCountedString struct {
	N uint32 `ndr:"pointer"`
	S string `ndr:"pointer,conformant,varying,length_is:N"`
}

type pointerLimited struct {
	N uint32 `ndr:"pointer,range:1:10"`
}

type signedUnion struct {
	Tag int32    `ndr:"unionTag,encapsulated"`
	A   uint32   `ndr:"unionField"`
	B   []uint32 `ndr:"unionField,pointer,conformant,size_is:Tag"`
}

func (u signedUnion) SwitchFunc(_ any) string {
	if u.Tag < 0 {
		return "A"
	}

	return "B"
}

type limited struct {
	N uint32 `ndr:"range:1:10"`
}
