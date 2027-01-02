// Copyright (c) 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.
//
// SPDX-License-Identifier: BSD-3-Clause

package edwards25519

import (
	"bytes"
	"encoding/hex"
	"math/big"
	mathrand "math/rand"
	"reflect"
	"slices"
	"testing"
	"testing/quick"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestScalarGenerate(t *testing.T) {
	f := func(sc Scalar) bool {
		return isReduced(sc.Bytes())
	}

	assert.NoError(t, quick.Check(f, quickCheckConfig(1024)))
}

func TestScalarSetCanonicalBytesRoundTrip(t *testing.T) {
	fromBytes := func(in [32]byte, sc Scalar) bool {
		in[len(in)-1] &= (1 << 4) - 1

		if _, err := sc.SetCanonicalBytes(in[:]); err != nil {
			return false
		}

		have := sc.Bytes()

		return bytes.Equal(in[:], have) && isReduced(have)
	}

	assert.NoError(t, quick.Check(fromBytes, quickCheckConfig(1024)))

	fromScalar := func(sc1, sc2 Scalar) bool {
		if _, err := sc2.SetCanonicalBytes(sc1.Bytes()); err != nil {
			return false
		}

		return sc1 == sc2
	}

	assert.NoError(t, quick.Check(fromScalar, quickCheckConfig(1024)))
}

func TestScalarSetCanonicalBytesShouldReject(t *testing.T) {
	testCases := []struct {
		name string
		have func(b []byte)
	}{
		{"ShouldRejectOrder", func(b []byte) { b[0]++ }},
		{"ShouldRejectLargerLastByte", func(b []byte) { b[31]++ }},
		{"ShouldRejectHighBit", func(b []byte) { b[31] |= 0x80 }},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			b, s := scMinusOne.Bytes(), *scOne

			tc.have(b)

			have, err := s.SetCanonicalBytes(b)

			assert.EqualError(t, err, "invalid scalar encoding")
			assert.Nil(t, have)
			assert.Equal(t, *scOne, s)
		})
	}
}

func TestScalarSetUniformBytes(t *testing.T) {
	mod, _ := new(big.Int).SetString("27742317777372353535851937790883648493", 10)
	mod.Add(mod, new(big.Int).Lsh(big.NewInt(1), 252))

	f := func(in [64]byte, sc Scalar) bool {
		if _, err := sc.SetUniformBytes(in[:]); err != nil {
			return false
		}

		have := sc.Bytes()
		expected := bigIntFromLittleEndianBytes(in[:])

		return isReduced(have) && expected.Mod(expected, mod).Cmp(bigIntFromLittleEndianBytes(have)) == 0
	}

	assert.NoError(t, quick.Check(f, quickCheckConfig(1024)))
}

func TestScalarBaseMultWithClampedScalar(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected string
	}{
		{"ShouldMultiplyRandom", "633d368491364dc9cd4c1bf891b1d59460face1644813240a313e61f2c88216e", "1d87a9026fd0126a5736fe1628c95dd419172b5b618457e041c9c861b2494a94"},
		{"ShouldMultiplyZeros", "0000000000000000000000000000000000000000000000000000000000000000", "693e47972caf527c7883ad1b39822f026f47db2ab0e1919955b8993aa04411d1"},
		{"ShouldMultiplyOnes", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "12e9a68b73fd5aacdbcaf3e88c46fea6ebedb1aa84eed1842f07f8edab65e3a7"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			p := new(Point).ScalarBaseMult(clampedScalar(t, decodeHex(tc.have)))

			assert.Equal(t, tc.expected, hex.EncodeToString(p.Bytes()))
		})
	}
}

func TestScalarMultiplyDistributesOverAdd(t *testing.T) {
	f := func(x, y, z Scalar) bool {
		var t1, t2, t3 Scalar

		t1.add(&x, &y)
		t1.multiply(&t1, &z)

		t2.multiply(&x, &z)
		t3.multiply(&y, &z)
		t2.add(&t2, &t3)

		return t1 == t2 && isReduced(t1.Bytes()) && isReduced(t2.Bytes())
	}

	assert.NoError(t, quick.Check(f, quickCheckConfig(1024)))
}

func (Scalar) Generate(rand *mathrand.Rand, _ int) reflect.Value {
	var s [32]byte

	switch roll := rand.Intn(100); {
	case roll == 0:
	case roll == 1:
		s = scOneBytes
	case roll == 2:
		s = scalarMinusOneBytes
	case roll < 5:
		rand.Read(s[:16])
		s[15] &= (1 << 5) - 1
	case roll < 10:
		s[31] = 1 << 4
		rand.Read(s[:16])
		s[15] &= (1 << 4) - 1
	default:
		rand.Read(s[:])
		s[31] &= (1 << 4) - 1
	}

	val := Scalar{}
	fiatScalarFromBytes((*[4]uint64)(&val.s), &s)
	fiatScalarToMontgomery(&val.s, (*fiatScalarNonMontgomeryDomainFieldElement)(&val.s))

	return reflect.ValueOf(val)
}

func quickCheckConfig(slowScale int) *quick.Config {
	cfg := new(quick.Config)

	if !testing.Short() {
		cfg.MaxCountScale = float64(slowScale)
	}

	return cfg
}

func bigIntFromLittleEndianBytes(b []byte) *big.Int {
	b = bytes.Clone(b)
	slices.Reverse(b)

	return new(big.Int).SetBytes(b)
}

// RFC 8032 Section 5.1.5.
func clampedScalar(t *testing.T, x []byte) *Scalar {
	t.Helper()

	var wide [64]byte

	require.Equal(t, 32, copy(wide[:], x))

	wide[0] &= 248
	wide[31] &= 63
	wide[31] |= 64

	s, err := new(Scalar).SetUniformBytes(wide[:])
	require.NoError(t, err)

	return s
}
