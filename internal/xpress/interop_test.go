// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package xpress

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSamba(t *testing.T) {
	var f struct {
		Cases []struct {
			Name    string `json:"name"`
			Size    int    `json:"size"`
			SHA256  string `json:"sha256"`
			Huffman string `json:"huffman"`
			LZ77    string `json:"lz77"`
		} `json:"cases"`
	}

	b, err := os.ReadFile("testdata/samba.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &f))
	require.NotEmpty(t, f.Cases)

	for _, tc := range f.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			testCases := []struct {
				name       string
				have       string
				decompress func(in []byte, size int) ([]byte, error)
			}{
				{"Huffman", tc.Huffman, DecompressHuffman},
				{"LZ77", tc.LZ77, DecompressLZ77},
			}

			for _, v := range testCases {
				t.Run(v.name, func(t *testing.T) {
					actual, err := v.decompress(mustHex(t, v.have), tc.Size)
					require.NoError(t, err)

					sum := sha256.Sum256(actual)
					assert.Equal(t, tc.SHA256, hex.EncodeToString(sum[:]))
				})
			}
		})
	}
}
