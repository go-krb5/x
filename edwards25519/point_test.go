// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package edwards25519

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestScalarBaseMultShouldMatchEd25519(t *testing.T) {
	const seeds = 2048

	for i := range uint64(seeds) {
		digest := sha512.Sum512(binary.LittleEndian.AppendUint64([]byte("seed"), i))
		seed := digest[:ed25519.SeedSize]
		expected := ed25519.NewKeyFromSeed(seed).Public()

		h := sha512.Sum512(seed)
		s := clampedScalar(t, h[:32])

		require.Equal(t, expected, ed25519.PublicKey(new(Point).ScalarBaseMult(s).Bytes()), "seed %x", seed)
		require.Equal(t, expected, ed25519.PublicKey(new(Point).ScalarMult(s, B).Bytes()), "seed %x", seed)
	}
}

func TestPointSetBytesShouldRejectInvalidEncodings(t *testing.T) {
	testCases := []struct {
		name string
		have []byte
		err  string
	}{
		{"ShouldRejectNil", nil, "edwards25519: invalid point encoding length"},
		{"ShouldRejectShort", make([]byte, 31), "edwards25519: invalid point encoding length"},
		{"ShouldRejectLong", make([]byte, 33), "edwards25519: invalid point encoding length"},
		{"ShouldRejectYOfTwo", append([]byte{2}, make([]byte, 31)...), "edwards25519: invalid point encoding"},
		{"ShouldRejectYOfTwoWithSign", append(append([]byte{2}, make([]byte, 30)...), 0x80), "edwards25519: invalid point encoding"},
		{"ShouldRejectYOfPrimePlusTwo", decodeHex("efffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), "edwards25519: invalid point encoding"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			p := NewGeneratorPoint()

			have, err := p.SetBytes(tc.have)

			assert.EqualError(t, err, tc.err)
			assert.Nil(t, have)
			assert.Equal(t, 1, p.Equal(B))
		})
	}
}

func TestPointAliasing(t *testing.T) {
	p, q := dalekScalarBasepoint, new(Point).Add(B, B)

	testCases := []struct {
		name string
		have func(v, p, q *Point) *Point
	}{
		{"ShouldAdd", (*Point).Add},
		{"ShouldSubtract", (*Point).Subtract},
		{"ShouldNegate", func(v, p, _ *Point) *Point { return v.Negate(p) }},
		{"ShouldMultByCofactor", func(v, p, _ *Point) *Point { return v.MultByCofactor(p) }},
		{"ShouldScalarMult", func(v, p, _ *Point) *Point { return v.ScalarMult(dalekScalar, p) }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			p1, q1 := *p, *q
			expected := tc.have(new(Point), &p1, &q1)

			assert.Equal(t, 1, p1.Equal(p))
			assert.Equal(t, 1, q1.Equal(q))

			assert.Same(t, &p1, tc.have(&p1, &p1, &q1))
			assert.Equal(t, 1, p1.Equal(expected))

			p1 = *p

			assert.Same(t, &q1, tc.have(&q1, &p1, &q1))
			assert.Equal(t, 1, q1.Equal(expected))

			expected = tc.have(new(Point), p, p)

			assert.Same(t, &p1, tc.have(&p1, &p1, &p1))
			assert.Equal(t, 1, p1.Equal(expected))
			checkOnCurve(t, &p1, &q1)
		})
	}
}

func TestPointShouldPanicWhenUninitialized(t *testing.T) {
	testCases := []struct {
		name string
		have func(p *Point)
	}{
		{"ShouldPanicInBytes", func(p *Point) { p.Bytes() }},
		{"ShouldPanicInAdd", func(p *Point) { new(Point).Add(B, p) }},
		{"ShouldPanicInSubtract", func(p *Point) { new(Point).Subtract(p, B) }},
		{"ShouldPanicInNegate", func(p *Point) { new(Point).Negate(p) }},
		{"ShouldPanicInEqual", func(p *Point) { B.Equal(p) }},
		{"ShouldPanicInScalarMult", func(p *Point) { new(Point).ScalarMult(dalekScalar, p) }},
		{"ShouldPanicInMultByCofactor", func(p *Point) { new(Point).MultByCofactor(p) }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.PanicsWithValue(t, "edwards25519: use of uninitialized Point", func() { tc.have(new(Point)) })
		})
	}
}

func TestScalarAtGroupOrder(t *testing.T) {
	const (
		zero     = "0000000000000000000000000000000000000000000000000000000000000000"
		minusOne = "ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"
	)

	testCases := []struct {
		name      string
		have      string
		canonical bool
		expected  string
	}{
		{"ShouldAcceptZero", zero, true, zero},
		{"ShouldAcceptOrderMinusOne", minusOne, true, minusOne},
		{"ShouldReduceOrder", "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010", false, zero},
		{"ShouldReduceOrderPlusOne", "eed3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010", false, "01" + zero[2:]},
		{"ShouldReduceTwiceOrderMinusOne", "d9a7ebb934c624b0ac39ef45bdf3bd2900000000000000000000000000000020", false, minusOne},
		{"ShouldReduceHighBit", "0000000000000000000000000000000000000000000000000000000000000080", false, "85344775474a7f9723b63a8be92ae76dffffffffffffffffffffffffffffff0f"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			s := *dalekScalar

			have, err := s.SetCanonicalBytes(decodeHex(tc.have))

			if tc.canonical {
				require.NoError(t, err)
				assert.Same(t, &s, have)
				assert.Equal(t, tc.expected, hex.EncodeToString(s.Bytes()))
			} else {
				assert.EqualError(t, err, "invalid scalar encoding")
				assert.Nil(t, have)
				assert.Equal(t, *dalekScalar, s)
			}

			assert.Equal(t, tc.expected, hex.EncodeToString(mustMultiplier(t, tc.have).Bytes()))
		})
	}
}

func TestScalarShouldRejectInvalidLengths(t *testing.T) {
	testCases := []struct {
		name string
		have func(s *Scalar, x []byte) (*Scalar, error)
		size int
		err  string
	}{
		{"ShouldRejectEmptyCanonical", (*Scalar).SetCanonicalBytes, 0, "invalid scalar length"},
		{"ShouldRejectShortCanonical", (*Scalar).SetCanonicalBytes, 31, "invalid scalar length"},
		{"ShouldRejectLongCanonical", (*Scalar).SetCanonicalBytes, 33, "invalid scalar length"},
		{"ShouldRejectEmptyUniform", (*Scalar).SetUniformBytes, 0, "edwards25519: invalid SetUniformBytes input length"},
		{"ShouldRejectUnpaddedUniform", (*Scalar).SetUniformBytes, 32, "edwards25519: invalid SetUniformBytes input length"},
		{"ShouldRejectLongUniform", (*Scalar).SetUniformBytes, 65, "edwards25519: invalid SetUniformBytes input length"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			s := *dalekScalar

			have, err := tc.have(&s, make([]byte, tc.size))

			assert.EqualError(t, err, tc.err)
			assert.Nil(t, have)
			assert.Equal(t, *dalekScalar, s)
		})
	}
}

func FuzzPointSetBytes(f *testing.F) {
	for _, tc := range smallOrderPoints {
		f.Add(decodeHex(tc.have))
	}

	for _, seed := range []string{spakeM, spakeN, "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "02", ""} {
		f.Add(decodeHex(seed))
	}

	f.Add(B.Bytes())

	f.Fuzz(func(t *testing.T, have []byte) {
		p := NewGeneratorPoint()

		out, err := p.SetBytes(have)
		if err != nil {
			require.Nil(t, out)
			require.Equal(t, 1, p.Equal(B))

			return
		}

		require.Same(t, p, out)
		checkOnCurve(t, p)

		encoded := p.Bytes()

		q, err := new(Point).SetBytes(encoded)
		require.NoError(t, err)
		require.Equal(t, 1, p.Equal(q))
		require.Equal(t, encoded, q.Bytes())

		if !bytes.Equal(have, encoded) {
			y := bytes.Clone(have)
			y[31] &= 0x7f

			reducible := y[31] == 0x7f && y[0] >= 0xed && bytes.Count(y[1:31], []byte{0xff}) == 30
			require.True(t, reducible || p.x.Equal(&I.x) == 1)
		}

		require.Equal(t, 1, timesOrder(new(Point).MultByCofactor(p)).Equal(I))
	})
}
