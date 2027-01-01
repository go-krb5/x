// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package ndr

import (
	"bytes"
	"encoding/hex"
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTopLevelPrimitive(t *testing.T) {
	testCases := []struct {
		name     string
		have     any
		expected string
	}{
		// MS-RPCE Section 2.2.6.3.
		{"Uint8", new(uint8), "0000000000000000"},
		{"Uint16", ptr(uint16(0x0102)), "0201000000000000"},
		{"Uint32", ptr(uint32(0x01020304)), "0403020100000000"},
		{"Uint64", ptr(uint64(0x0102030405060708)), "0807060504030201"},
		{"Int32", ptr(int32(-1)), "ffffffff00000000"},
		{"Float32", ptr(float32(1)), "0000803f00000000"},
		{"Bool", ptr(true), "0100000000000000"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := Marshal(tc.have)
			require.NoError(t, err)
			assert.Equal(t, "01100800cccccccc"+tc.expected, hex.EncodeToString(b))

			actual := reflect.New(reflect.TypeOf(tc.have).Elem()).Interface()
			require.NoError(t, NewDecoder(bytes.NewReader(b)).Decode(actual))
			assert.Equal(t, tc.have, actual)
		})
	}
}

func TestTopLevelPrimitiveIsPadded(t *testing.T) {
	var buf bytes.Buffer

	enc := NewEncoder(&buf)
	require.NoError(t, enc.Encode(ptr(uint16(1))))
	require.NoError(t, enc.Encode(&SimpleTest{A: 2, B: 3}))
	require.NoError(t, enc.Encode(ptr(uint32(4))))

	var (
		first  uint16
		second SimpleTest
		third  uint32
	)

	dec := NewDecoder(&buf)
	require.NoError(t, dec.Decode(&first))
	require.NoError(t, dec.Decode(&second))
	require.NoError(t, dec.Decode(&third))

	assert.Equal(t, uint16(1), first)
	assert.Equal(t, SimpleTest{A: 2, B: 3}, second)
	assert.Equal(t, uint32(4), third)
	require.Error(t, dec.Decode(&third))
}

func ptr[T any](v T) *T {
	return &v
}
