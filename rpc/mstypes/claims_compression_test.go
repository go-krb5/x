// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package mstypes

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/rpc/ndr"
)

func TestClaimsSetCompressionFormats(t *testing.T) {
	f := loadSamba(t)
	require.NotEmpty(t, f.Claims)

	set := unhex(t, f.Claims[0].Set)
	expected := claimsSet(t, f.Claims[0].Arrays)
	size := uint32(len(set)) //nolint:gosec // The fixture is small.

	testCases := []struct {
		name     string
		have     []byte
		format   uint16
		size     uint32
		opts     []ClaimsSetOption
		expected ClaimsSet
		err      string
	}{
		// MS-ADTS Section 2.2.18.4.
		{"None", set, CompressionFormatNone, size, nil, expected, ""},
		{"LZNT1", lznt1Literals(set), CompressionFormatLZNT1, size, nil, expected, ""},
		{"XPress", lz77Literals(set), CompressionFormatXPress, size, nil, expected, ""},
		{"Unknown", set, 1, size, nil, ClaimsSet{}, "unknown compression format 1"},
		{"UnknownIsNeverSkipped", set, 5, size, skipConsistencyChecks(), ClaimsSet{}, "unknown compression format 5"},
		// MS-ADTS Section 3.1.1.11.2.10.
		{"Size", set, CompressionFormatNone, size + 1, nil, ClaimsSet{}, "is not the declared uncompressed size"},
		{"SizeSkipped", set, CompressionFormatNone, size + 1, skipConsistencyChecks(), expected, ""},
		{"SizeOfLZNT1", lznt1Literals(set), CompressionFormatLZNT1, size + 1, nil, ClaimsSet{}, "error decompressing ClaimsSet"},
		{"SizeOfXPressIsNeverSkipped", lz77Literals(set), CompressionFormatXPress, size + 1, skipConsistencyChecks(), ClaimsSet{},
			"error decompressing ClaimsSet"},
		{"SizeTooLarge", lz77Literals(set), CompressionFormatXPress, 1<<32 - 1, nil, ClaimsSet{}, "exceeds the maximum"},
		{"Empty", nil, CompressionFormatNone, 0, nil, ClaimsSet{}, "no bytes available for ClaimsSet"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			m := ClaimsSetMetadata{
				ClaimsSetSize:             uint32(len(tc.have)), //nolint:gosec // The fixture is small.
				ClaimsSetBytes:            tc.have,
				CompressionFormat:         tc.format,
				UncompressedClaimsSetSize: tc.size,
			}

			actual, err := m.ClaimsSet(tc.opts...)
			if tc.err != "" {
				require.ErrorContains(t, err, tc.err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, actual)
		})
	}
}

func TestClaimsSetIsEmptyAfterError(t *testing.T) {
	f := loadSamba(t)
	require.NotEmpty(t, f.Claims)

	set := unhex(t, f.Claims[0].Set)

	testCases := []struct {
		name string
		have []ClaimsSetOption
	}{
		// MS-ADTS Section 3.1.1.11.2.10.
		{"Default", nil},
		{"SkippedConsistencyChecks", skipConsistencyChecks()},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			b := set[:len(set)-16]
			b = append([]byte(nil), b...)
			binary.LittleEndian.PutUint32(b[8:], binary.LittleEndian.Uint32(b[8:])-16)

			m := ClaimsSetMetadata{ClaimsSetBytes: b, UncompressedClaimsSetSize: uint32(len(b))} //nolint:gosec // The fixture is small.

			actual, err := m.ClaimsSet(tc.have...)

			require.Error(t, err)
			assert.Equal(t, ClaimsSet{}, actual)
		})
	}
}

func TestClaimsSetConsistencyChecks(t *testing.T) {
	valid := ClaimsSet{ClaimsArrayCount: 1, ClaimsArrays: []ClaimsArray{{ClaimsSourceType: ClaimsSourceTypeCertificate}}}
	expected := valid
	expected.ClaimsArrayCount = 9

	b, err := ndr.Marshal(&valid)
	require.NoError(t, err)
	require.Equal(t, uint32(1), binary.LittleEndian.Uint32(b[20:]))
	binary.LittleEndian.PutUint32(b[20:], 9)

	testCases := []struct {
		name string
		have []ClaimsSetOption
		err  string
	}{
		// MS-RPCE Section 3.1.1.5.3.2.1.1.
		{"Default", nil, "maximum count 1 is not the 9"},
		{"Disabled", []ClaimsSetOption{WithClaimsSetSkipConsistencyChecks(false)}, "maximum count 1 is not the 9"},
		{"Skipped", skipConsistencyChecks(), ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			m := ClaimsSetMetadata{ClaimsSetBytes: b, UncompressedClaimsSetSize: uint32(len(b))} //nolint:gosec // The test case is small.

			actual, err := m.ClaimsSet(tc.have...)
			if tc.err != "" {
				require.ErrorContains(t, err, tc.err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, expected, actual)
		})
	}
}

func skipConsistencyChecks() []ClaimsSetOption {
	return []ClaimsSetOption{WithClaimsSetSkipConsistencyChecks(true)}
}

func lz77Literals(in []byte) (out []byte) {
	for i := 0; i < len(in); i += 32 {
		group := in[i:min(i+32, len(in))]
		out = binary.LittleEndian.AppendUint32(out, uint32(1<<(32-len(group))-1))
		out = append(out, group...)
	}

	return out
}

func lznt1Literals(in []byte) (out []byte) {
	for i := 0; i < len(in); i += 4096 {
		chunk := in[i:min(i+4096, len(in))]
		out = binary.LittleEndian.AppendUint16(out, uint16(0x3000|len(chunk)-1)) //nolint:gosec // The chunk has at most 4096 octets.
		out = append(out, chunk...)
	}

	return out
}
