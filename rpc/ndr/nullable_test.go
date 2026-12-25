// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package ndr

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPointers(t *testing.T) {
	testCases := []struct {
		name     string
		have     structWithPointers
		expected string
	}{
		// C706 Section 14.3.10.
		{"Null", structWithPointers{A: 1}, "00000200" + "01000000" + "00000000" + "00000000"},
		{"Pointer", structWithPointers{A: 1, P: &referent{[]uint16{7}}}, "00000200" + "01000000" + "04000200" + "00000000" +
			"01000000" + "0700"},
		{"Value", structWithPointers{A: 1, V: referent{[]uint16{7}}}, "00000200" + "01000000" + "00000000" + "04000200" +
			"01000000" + "0700"},
		{"Both", structWithPointers{A: 1, P: &referent{[]uint16{7}}, V: referent{[]uint16{8, 9}}},
			"00000200" + "01000000" + "04000200" + "08000200" + "01000000" + "0700" + "0000" + "02000000" + "08000900"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := Marshal(&tc.have)
			require.NoError(t, err)

			body := hex.EncodeToString(b[16:])
			assert.Equal(t, tc.expected, body[:len(tc.expected)])
			assert.Empty(t, strings.Trim(body[len(tc.expected):], "0"))

			var actual structWithPointers

			require.NoError(t, NewDecoder(bytes.NewReader(b)).Decode(&actual))
			assert.Equal(t, tc.have, actual)
		})
	}
}

func TestPointersToSameType(t *testing.T) {
	testCases := []struct {
		name string
		have int
		err  string
	}{
		{"One", 1, ""},
		{"Few", 100, ""},
		{"TooMany", 2 * maxReferentDepth, "more than 1000 pointers are nested"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var (
				have *linked
				body = "01100800cccccccc"
			)

			for i := range tc.have {
				have = &linked{A: uint32(i), Next: have}
			}

			b, err := Marshal(have)

			if tc.err != "" {
				require.ErrorContains(t, err, tc.err)

				b, err = hex.DecodeString(body + hexUint32(8*uint32(tc.have)+8) + "00000000" + "00000200" + //nolint:gosec // A small number.
					strings.Repeat("0000000000000000", tc.have) + "00000000")
				require.NoError(t, err)

				for i := range tc.have {
					binary.LittleEndian.PutUint32(b[24+8*i:], uint32(0x00020004+4*i))
				}

				require.ErrorContains(t, NewDecoder(bytes.NewReader(b)).Decode(new(linked)), tc.err)

				return
			}

			require.NoError(t, err)

			actual := new(linked)
			require.NoError(t, NewDecoder(bytes.NewReader(b)).Decode(actual))
			assert.Equal(t, have, actual)
		})
	}
}

func TestDecodeIntoPopulated(t *testing.T) {
	shared := new(linked)

	testCases := []struct {
		name     string
		have     any
		target   any
		expected any
	}{
		// C706 Section 14.3.10.
		{"SharedReferent", &pair{&linked{A: 1}, &linked{A: 2}}, &pair{shared, shared}, &pair{&linked{A: 1}, &linked{A: 2}}},
		{"ShorterChain", &linked{A: 1}, &linked{A: 3, Next: &linked{A: 4}}, &linked{A: 1}},
		{"ShorterNestedChain", &linked{A: 1, Next: &linked{A: 2}}, &linked{A: 3, Next: &linked{A: 4, Next: &linked{A: 5}}},
			&linked{A: 1, Next: &linked{A: 2}}},
		{"NullValue", &structWithPointers{A: 1}, &structWithPointers{A: 2, P: &referent{[]uint16{7}}, V: referent{[]uint16{8}}},
			&structWithPointers{A: 1}},
		{"NullArray", &pointerArray{}, &pointerArray{[]uint16{7}}, &pointerArray{}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := Marshal(tc.have)
			require.NoError(t, err)

			require.NoError(t, NewDecoder(bytes.NewReader(b)).Decode(tc.target))
			assert.Equal(t, tc.expected, tc.target)
		})
	}
}

func TestEncodeAfterTooManyPointers(t *testing.T) {
	// The top-level type is the first of the referents.
	var largest *linked
	for range maxReferentDepth {
		largest = &linked{Next: largest}
	}

	enc := NewEncoder(new(bytes.Buffer))
	require.ErrorContains(t, enc.Encode(&linked{Next: largest}), "more than 1000 pointers are nested")
	require.NoError(t, enc.Encode(largest))
}

func TestEncodeCycle(t *testing.T) {
	have := new(linked)
	have.Next = have

	_, err := Marshal(have)
	require.ErrorContains(t, err, "more than 1000 pointers are nested")
}

func hexUint32(v uint32) string {
	return hex.EncodeToString(binary.LittleEndian.AppendUint32(nil, v))
}

type linked struct {
	A    uint32
	Next *linked `ndr:"pointer"`
}

type pair struct {
	P *linked `ndr:"pointer"`
	Q *linked `ndr:"pointer"`
}

type pointerArray struct {
	S []uint16 `ndr:"pointer,conformant"`
}

type referent struct {
	X []uint16 `ndr:"conformant"`
}

func (r referent) IsNull() bool {
	return r.X == nil
}

type structWithPointers struct {
	A uint32
	P *referent `ndr:"pointer"`
	V referent  `ndr:"pointer"`
}

var (
	_ Nullable = referent{}
)
