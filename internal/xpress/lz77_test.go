// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package xpress

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecompressLZ77(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		size     int
		expected string
		err      error
	}{
		// MS-XCA Section 3.1.
		{"Literals", lz77Alphabet, 26, "abcdefghijklmnopqrstuvwxyz", nil},
		{"LongMatch", lz77Repeated, 300, strings.Repeat("abc", 100), nil},
		// MS-XCA Section 2.4.4.
		{"SharedLengthNibbles", "ffffff1f6162631700121700", 3 + 12 + 11, strings.Repeat("abc", 8) + "ab", nil},
		{"Length32Bits", "ffffff7f610700" + "0fff0000" + "70110100", 1 + 70000 + 3, strings.Repeat("a", 70004), nil},
		{"Empty", "", 0, "", nil},
		{"NegativeSize", "", -1, "", ErrInvalidSize},
		{"TruncatedFlags", "3f0000", 1, "", ErrCorrupt},
		{"TruncatedLiteral", "0000000061", 1, "", ErrCorrupt},
		{"TruncatedLiteralAfterMatch", "ffffff5f610000", 4, "", ErrCorrupt},
		{"EndAtSetFlag", "ffffff7f61", 1, "a", nil},
		{"TruncatedMatch", "ffffff7f6107", 10, "", ErrCorrupt},
		{"MatchBeforeStart", "ffffff7f610800", 4, "", ErrCorrupt},
		{"LengthBelowMinimum", "ffffff7f6107000fff1500", 100, "", ErrCorrupt},
		{"OutputTooLong", lz77Alphabet, 25, "", ErrCorrupt},
		{"MatchTooLong", lz77Repeated, 299, "", ErrCorrupt},
		{"OutputTooShort", lz77Alphabet, 27, "", ErrCorrupt},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := DecompressLZ77(mustHex(t, tc.have), tc.size)
			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, string(actual))
		})
	}
}

func TestDecompressLZNT1(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		size     int
		expected string
		err      error
	}{
		// MS-XCA Section 3.3.
		{"Example", lznt1Example, 142, lznt1Text, nil},
		// MS-XCA Section 2.5.1.2.
		{"EndOfBuffer", lznt1Example + "0000", 142, lznt1Text, nil},
		{"Uncompressed", "0230616263", 3, "abc", nil},
		{"SeveralChunks", "0230616263" + "01306465" + lznt1Example, 147, "abcde" + lznt1Text, nil},
		{"Empty", "", 0, "", nil},
		{"NegativeSize", "", -1, "", ErrInvalidSize},
		{"InvalidSignature", "0220616263", 3, "", ErrCorrupt},
		{"TruncatedHeader", "02", 3, "", ErrCorrupt},
		{"TruncatedChunk", "02306162", 3, "", ErrCorrupt},
		{"TruncatedWord", "02b0026100", 4, "", ErrCorrupt},
		// MS-XCA Section 2.5.1.4.
		{"MatchBeforeChunk", "0230616263" + "03b002610010", 8, "", ErrCorrupt},
		{"MatchWithinChunk", "03b002610000", 4, "aaaa", nil},
		{"OutputTooLong", lznt1Example, 141, "", ErrCorrupt},
		{"OutputTooShort", lznt1Example, 143, "", ErrCorrupt},
		{"ChunkTooLong", "03b00261ff0f", 4099, "", ErrCorrupt},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := DecompressLZNT1(mustHex(t, tc.have), tc.size)
			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, string(actual))
		})
	}
}

func FuzzDecompressLZ77(f *testing.F) {
	f.Add([]byte{0xff, 0xff, 0xff, 0x1f, 0x61, 0x62, 0x63, 0x17, 0x00, 0x0f, 0xff, 0x26, 0x01}, uint16(300))
	f.Fuzz(func(t *testing.T, in []byte, size uint16) {
		if out, err := DecompressLZ77(in, int(size)); err == nil {
			assert.Len(t, out, int(size))
		}
	})
}

func FuzzDecompressLZNT1(f *testing.F) {
	f.Add([]byte{0x03, 0xb0, 0x02, 0x61, 0x00, 0x00}, uint16(4))
	f.Fuzz(func(t *testing.T, in []byte, size uint16) {
		if out, err := DecompressLZNT1(in, int(size)); err == nil {
			assert.Len(t, out, int(size))
		}
	})
}
