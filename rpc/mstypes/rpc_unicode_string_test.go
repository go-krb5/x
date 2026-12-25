// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package mstypes

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/rpc/ndr"
)

func Test_RPCUnicodeString(t *testing.T) {
	a := new(TestRPCUnicodeString)
	hexStr := TestNDRHeader + TestRPCUnicodeStringBytes
	b, _ := hex.DecodeString(hexStr)
	dec := ndr.NewDecoder(bytes.NewReader(b))

	err := dec.Decode(a)
	if err != nil {
		t.Fatal(err)
	}

	assert.Equal(t, TestRPCUnicodeStringValue, a.RPCStr.Value, "String value not as expected")
}

func TestRPCUnicodeStringRoundTrip(t *testing.T) {
	testCases := []struct {
		name string
		have string
	}{
		{"ShouldKeepText", "ab"},
		{"ShouldKeepTrailingNUL", "a\x00"},
		{"ShouldKeepOnlyNUL", "\x00"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			str, err := NewRPCUnicodeString(tc.have)
			require.NoError(t, err)

			expected := &TestRPCUnicodeString{RPCStr: str}

			b, err := ndr.Marshal(expected)
			require.NoError(t, err)

			have := new(TestRPCUnicodeString)

			require.NoError(t, ndr.NewDecoder(bytes.NewReader(b)).Decode(have))
			assert.Equal(t, expected, have)

			again, err := ndr.Marshal(have)
			require.NoError(t, err)
			assert.Equal(t, b, again)
		})
	}
}

type TestRPCUnicodeString struct {
	RPCStr     RPCUnicodeString
	OtherValue uint32
}
