// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package ndr

import (
	"bytes"
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecodeNamedTypes(t *testing.T) {
	type (
		boolean    bool
		unsigned8  uint8
		unsigned16 uint16
		unsigned32 uint32
		unsigned64 uint64
		signed8    int8
		signed16   int16
		signed32   int32
		signed64   int64
		float      float32
		double     float64
		text       string
	)

	type message struct {
		Boolean    boolean
		Unsigned8  unsigned8
		Unsigned16 unsigned16
		Unsigned32 unsigned32
		Unsigned64 unsigned64
		Signed8    signed8
		Signed16   signed16
		Signed32   signed32
		Signed64   signed64
		Float      float
		Double     double
		Text       text `ndr:"conformant,varying"`
	}

	testCases := []struct {
		name string
		have message
	}{
		{"Zero", message{}},
		{"Largest", message{
			true, math.MaxUint8, math.MaxUint16, math.MaxUint32, math.MaxUint64,
			math.MaxInt8, math.MaxInt16, math.MaxInt32, math.MaxInt64, math.MaxFloat32, math.MaxFloat64, "text",
		}},
		{"Smallest", message{
			false, 0, 0, 0, 0,
			math.MinInt8, math.MinInt16, math.MinInt32, math.MinInt64, -math.MaxFloat32, -math.MaxFloat64, "",
		}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := Marshal(&tc.have)
			require.NoError(t, err)

			var actual message

			require.NoError(t, NewDecoder(bytes.NewReader(b)).Decode(&actual))
			assert.Equal(t, tc.have, actual)
		})
	}
}
