// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package aescts

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOpenSSL(t *testing.T) {
	var f struct {
		Cases []struct {
			Name       string `json:"name"`
			Key        string `json:"key"`
			IV         string `json:"iv"`
			Plaintext  string `json:"plaintext"`
			Ciphertext string `json:"ciphertext"`
		} `json:"cases"`
	}

	b, err := os.ReadFile("testdata/openssl.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &f))
	require.NotEmpty(t, f.Cases)

	for _, tc := range f.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			key, iv, plaintext := unhex(t, tc.Key), unhex(t, tc.IV), unhex(t, tc.Plaintext)

			next, c, err := Encrypt(key, iv, plaintext)
			require.NoError(t, err)
			assert.Equal(t, tc.Ciphertext, hex.EncodeToString(c))

			// RFC 3962 Section 5.
			start := max((len(c)-1)/16*16-16, 0)
			assert.Equal(t, c[start:start+16], next)

			p, err := Decrypt(key, iv, unhex(t, tc.Ciphertext))
			require.NoError(t, err)
			assert.Equal(t, tc.Plaintext, hex.EncodeToString(p))
		})
	}
}

func TestRFC8009(t *testing.T) {
	const (
		plaintext = "000102030405060708090A0B0C0D0E0F1011121314"
		ke128     = "9B197DD1E8C5609D6E67C3E37C62C72E"
		ke256     = "56AB22BEE63D82D7BC5227F6773F8EA7A5EB1C825160C38312980C442E5C7E49"
	)

	testCases := []struct {
		name       string
		key        string
		confounder string
		have       int
		expected   string
	}{
		// RFC 8009 Appendix A.
		{"AES128Plaintext0", ke128, "7E5895EAF2672435BAD817F545A37148", 0, "EF85FB890BB8472F4DAB20394DCA781D"},
		{"AES128Plaintext6", ke128, "7BCA285E2FD4130FB55B1A5C83BC5B24", 6, "84D7F30754ED987BAB0BF3506BEB09CFB55402CEF7E6"},
		{"AES128Plaintext16", ke128, "56AB21713FF62C0A1457200F6FA9948F", 16, "3517D640F50DDC8AD3628722B3569D2AE07493FA8263254080EA65C1008E8FC2"},
		{"AES128Plaintext21", ke128, "A7A4E29A4728CE10664FB64E49AD3FAC", 21, "720F73B18D9859CD6CCB4346115CD336C70F58EDC0C4437C5573544C31C813BCE1E6D072C1"},
		{"AES256Plaintext0", ke256, "F764E9FA15C276478B2C7D0C4E5F58E4", 0, "41F53FA5BFE7026D91FAF9BE959195A0"},
		{"AES256Plaintext6", ke256, "B80D3251C1F6471494256FFE712D0B9A", 6, "4ED7B37C2BCAC8F74F23C1CF07E62BC7B75FB3F637B9"},
		{"AES256Plaintext16", ke256, "53BF8A0D105265D4E276428624CE5E63", 16, "BC47FFEC7998EB91E8115CF8D19DAC4BBBE2E163E87DD37F49BECA92027764F6"},
		{"AES256Plaintext21", ke256, "763E65367E864F02F55153C7E3B58AF1", 21, "40013E2DF58E8751957D2878BCD2D6FE101CCFD556CB1EAE79DB3C3EE86429F2B2A602AC86"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			p := unhex(t, tc.confounder+plaintext[:2*tc.have])

			_, c, err := Encrypt(unhex(t, tc.key), make([]byte, 16), p) //nolint:gosec // The test uses fixed values.
			require.NoError(t, err)
			assert.Equal(t, unhex(t, tc.expected), c)

			d, err := Decrypt(unhex(t, tc.key), make([]byte, 16), unhex(t, tc.expected))
			require.NoError(t, err)
			assert.Equal(t, p, d)
		})
	}
}

func TestEncryptShortInput(t *testing.T) {
	const short = "input shorter than a block"

	testCases := []struct {
		name     string
		have     []byte
		opts     []Option
		expected []byte
		err      string
	}{
		// RFC 3962 Section 5.
		{"Padded", []byte(short[:5]), nil, append([]byte(short[:5]), make([]byte, 11)...), ""},
		{"EmptyIsPadded", nil, nil, make([]byte, 16), ""},
		{"BlockIsNotPadded", []byte(short[:16]), nil, []byte(short[:16]), ""},
		{"Rejected", []byte(short[:5]), []Option{WithRejectShortInput(true)}, nil, "plaintext is not large enough. It is less than one block size. Blocksize:16; Plaintext:5"},
		{"EmptyIsRejected", nil, []Option{WithRejectShortInput(true)}, nil, "plaintext is not large enough. It is less than one block size. Blocksize:16; Plaintext:0"},
		{"BlockIsNotRejected", []byte(short[:16]), []Option{WithRejectShortInput(true)}, []byte(short[:16]), ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			key, iv := make([]byte, 16), make([]byte, 16)

			_, c, err := Encrypt(key, iv, tc.have, tc.opts...) //nolint:gosec // The test uses fixed values.
			if tc.err != "" {
				require.EqualError(t, err, tc.err)

				return
			}

			require.NoError(t, err)

			actual, err := Decrypt(key, iv, c)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, actual)
		})
	}
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()

	b, err := hex.DecodeString(s)
	require.NoError(t, err)

	return b
}
