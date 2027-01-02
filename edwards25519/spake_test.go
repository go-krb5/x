// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package edwards25519

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSPAKEVectors(t *testing.T) {
	m, n := mustPoint(t, spakeM), mustPoint(t, spakeN)

	for _, tc := range spakeVectors {
		t.Run(tc.name, func(t *testing.T) {
			w, x, y := mustMultiplier(t, tc.prf), mustMultiplier(t, tc.x), mustMultiplier(t, tc.y)

			assert.Equal(t, tc.w, hex.EncodeToString(w.Bytes()))

			publicX, publicY := new(Point).ScalarBaseMult(x), new(Point).ScalarBaseMult(y)

			assertPoint(t, tc.publicX, publicX)
			assertPoint(t, tc.publicY, publicY)

			wM, wN := new(Point).ScalarMult(w, m), new(Point).ScalarMult(w, n)

			assertPoint(t, tc.t, new(Point).Add(publicX, wM))
			assertPoint(t, tc.s, new(Point).Add(publicY, wN))

			peerT, peerS := mustPoint(t, tc.t), mustPoint(t, tc.s)

			assertPoint(t, tc.k, new(Point).ScalarMult(x, new(Point).Subtract(peerS, wN)))
			assertPoint(t, tc.k, new(Point).ScalarMult(y, new(Point).Subtract(peerT, wM)))
		})
	}
}

func TestSPAKEVectorsWithMultByCofactor(t *testing.T) {
	m, n := mustPoint(t, spakeM), mustPoint(t, spakeN)

	for _, tc := range spakeVectors {
		t.Run(tc.name, func(t *testing.T) {
			w, x, y := mustMultiplier(t, tc.prf), mustDividedByCofactor(t, tc.x), mustDividedByCofactor(t, tc.y)

			publicX, publicY := new(Point).ScalarBaseMult(x), new(Point).ScalarBaseMult(y)

			assertPoint(t, tc.publicX, publicX.MultByCofactor(publicX))
			assertPoint(t, tc.publicY, publicY.MultByCofactor(publicY))

			k := mustPoint(t, tc.s)
			k.Subtract(k, new(Point).ScalarMult(w, n))

			assertPoint(t, tc.k, k.ScalarMult(x, k.MultByCofactor(k)))

			k = mustPoint(t, tc.t)
			k.Subtract(k, new(Point).ScalarMult(w, m))

			assertPoint(t, tc.k, k.ScalarMult(y, k.MultByCofactor(k)))
		})
	}
}

func TestSPAKEMultiplierShouldNotBeCanonical(t *testing.T) {
	for _, tc := range spakeVectors {
		t.Run(tc.name, func(t *testing.T) {
			_, err := new(Scalar).SetCanonicalBytes(decodeHex(tc.prf))

			assert.EqualError(t, err, "invalid scalar encoding")
		})
	}
}

func TestSPAKEConstantsShouldBeInPrimeOrderSubgroup(t *testing.T) {
	testCases := []struct {
		name string
		have string
	}{
		{"ShouldCheckM", spakeM},
		{"ShouldCheckN", spakeN},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			p := mustPoint(t, tc.have)

			assertPoint(t, tc.have, p)
			assert.Equal(t, 1, timesOrder(p).Equal(I))
		})
	}
}

func mustPoint(t *testing.T, have string) *Point {
	t.Helper()

	p, err := new(Point).SetBytes(decodeHex(have))
	require.NoError(t, err)

	return p
}

func mustMultiplier(t *testing.T, have string) *Scalar {
	t.Helper()

	wide := make([]byte, 64)
	copy(wide, decodeHex(have))

	s, err := new(Scalar).SetUniformBytes(wide)
	require.NoError(t, err)

	return s
}

func mustDividedByCofactor(t *testing.T, have string) *Scalar {
	t.Helper()

	b := decodeHex(have)
	require.Zero(t, b[0]&7)

	for i := range b {
		b[i] >>= 3

		if i < len(b)-1 {
			b[i] |= b[i+1] << 5
		}
	}

	s, err := new(Scalar).SetCanonicalBytes(b)
	require.NoError(t, err)

	return s
}

func assertPoint(t *testing.T, expected string, have *Point) {
	t.Helper()

	checkOnCurve(t, have)
	assert.Equal(t, expected, hex.EncodeToString(have.Bytes()))
}

func timesOrder(p *Point) *Point {
	minusOne, _ := new(Scalar).SetCanonicalBytes(scalarMinusOneBytes[:])
	q := new(Point).ScalarMult(minusOne, p)

	return q.Add(q, p)
}
