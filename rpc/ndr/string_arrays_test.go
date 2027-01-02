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

func TestArrayOfStrings(t *testing.T) {
	testCases := []struct {
		name     string
		have     any
		common   bool
		expected string
	}{
		// MS-RPCE Section 2.2.4.4.
		{"Conformant", &conformantStrings{[]string{"ab", "c"}}, false, "00000200" + "02000000" +
			"02000000" + "00000000" + "02000000" + "61006200" + "01000000" + "00000000" + "01000000" + "63000000"},
		{"ConformantEmpty", &conformantStrings{[]string{}}, false, "00000200" + "00000000"},
		{"ConformantTwoDimensions", &conformantStringMatrix{[][]string{{"a"}, {"b"}}}, false, "00000200" + "02000000" + "01000000" +
			"01000000" + "00000000" + "01000000" + "61000000" + "01000000" + "00000000" + "01000000" + "62000000" + "00000000"},
		// C706 Section 14.3.5.
		{"CommonStringLength", &conformantStrings{[]string{"ab", "c"}}, true, "00000200" + "02000000" + "02000000" +
			"00000000" + "02000000" + "61006200" + "00000000" + "01000000" + "63000000" + "00000000"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer

			enc := NewEncoder(&buf)
			enc.CommonStringLength = tc.common
			require.NoError(t, enc.Encode(tc.have))
			assert.Equal(t, tc.expected, hex.EncodeToString(buf.Bytes()[16:]))

			actual := reflect.New(reflect.TypeOf(tc.have).Elem()).Interface()
			dec := NewDecoder(&buf)
			dec.CommonStringLength = tc.common
			require.NoError(t, dec.Decode(actual))
			assert.Equal(t, tc.have, actual)
		})
	}
}

type conformantStrings struct {
	S []string `ndr:"conformant"`
}

type conformantStringMatrix struct {
	S [][]string `ndr:"conformant"`
}
