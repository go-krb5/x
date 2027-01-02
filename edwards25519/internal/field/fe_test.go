// Copyright (c) 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.
//
// SPDX-License-Identifier: BSD-3-Clause

package field

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"math/big"
	"math/bits"
	mathrand "math/rand"
	"reflect"
	"slices"
	"testing"
	"testing/quick"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMultiplyDistributesOverAdd(t *testing.T) {
	f := func(x, y, z Element) bool {
		t1 := new(Element).Add(&x, &y)
		t1.Multiply(t1, &z)

		t2 := new(Element).Multiply(&x, &z)
		t3 := new(Element).Multiply(&y, &z)
		t2.Add(t2, t3)

		return t1.Equal(t2) == 1 && isInBounds(t1) && isInBounds(t2)
	}

	assert.NoError(t, quick.Check(f, quickCheckConfig(1024)))
}

func TestMul64to128(t *testing.T) {
	testCases := []struct {
		name     string
		a, b     uint64
		adds     int
		expected uint128
	}{
		{"ShouldMultiplyLow", 5, 5, 0, uint128{lo: 0x19}},
		{"ShouldMultiplyHigh", 1<<54 - 1, 1<<54 - 1, 0, uint128{lo: 0xff80000000000001, hi: 0xfffffffffff}},
		{"ShouldAccumulate", 1125899906842661, 2097155, 4, uint128{lo: 16888498990613035, hi: 640}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			r := mul(tc.a, tc.b)

			for range tc.adds {
				r = addMul(r, tc.a, tc.b)
			}

			assert.Equal(t, tc.expected, r)
		})
	}
}

func TestSetBytesRoundTrip(t *testing.T) {
	fromBytes := func(in [32]byte, fe Element) bool {
		if _, err := fe.SetBytes(in[:]); err != nil {
			return false
		}

		in[len(in)-1] &= (1 << 7) - 1

		return bytes.Equal(in[:], fe.Bytes()) && isInBounds(&fe)
	}

	assert.NoError(t, quick.Check(fromBytes, nil))

	fromElement := func(fe, r Element) bool {
		if _, err := r.SetBytes(fe.Bytes()); err != nil {
			return false
		}

		fe.reduce()
		r.reduce()

		return fe == r
	}

	assert.NoError(t, quick.Check(fromElement, nil))
}

func TestSetBytesFixedVectors(t *testing.T) {
	testCases := []struct {
		name     string
		have     []byte
		expected Element
	}{
		{
			"ShouldMatchDalekFirst",
			[]byte{74, 209, 69, 197, 70, 70, 161, 222, 56, 226, 229, 19, 112, 60, 25, 92, 187, 74, 222, 56, 50, 153, 51, 233, 40, 74, 57, 6, 160, 185, 213, 31},
			Element{358744748052810, 1691584618240980, 977650209285361, 1429865912637724, 560044844278676},
		},
		{
			"ShouldMatchDalekSecond",
			[]byte{199, 23, 106, 112, 61, 77, 216, 79, 186, 60, 11, 118, 13, 16, 103, 15, 42, 32, 83, 250, 44, 57, 204, 198, 78, 199, 253, 119, 146, 172, 3, 122},
			Element{84926274344903, 473620666599931, 365590438845504, 1028470286882429, 2146499180330972},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			have, err := new(Element).SetBytes(tc.have)
			require.NoError(t, err)

			assert.Equal(t, 1, have.Equal(&tc.expected))
			assert.Equal(t, tc.have, tc.expected.Bytes())
		})
	}
}

func TestSetBytesEdgeCases(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected string
	}{
		{"ShouldKeepPrimeMinusOne", "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
		{"ShouldReducePrime", "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "0000000000000000000000000000000000000000000000000000000000000000"},
		{"ShouldReduceLargest", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "1200000000000000000000000000000000000000000000000000000000000000"},
		{"ShouldIgnoreHighBit", "0100000000000000000000000000000000000000000000000000000000000080", "0100000000000000000000000000000000000000000000000000000000000000"},
		{"ShouldIgnoreHighBitAndReduce", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "1200000000000000000000000000000000000000000000000000000000000000"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			have, err := new(Element).SetBytes(decodeHex(tc.have))
			require.NoError(t, err)

			assert.Equal(t, tc.expected, hex.EncodeToString(have.Bytes()))
		})
	}
}

func TestSetBytesShouldRejectInvalidLength(t *testing.T) {
	testCases := []struct {
		name string
		have int
	}{
		{"ShouldRejectEmpty", 0},
		{"ShouldRejectShort", 31},
		{"ShouldRejectLong", 33},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			v := *feOne

			have, err := v.SetBytes(make([]byte, tc.have))

			assert.EqualError(t, err, "edwards25519: invalid field element input size")
			assert.Nil(t, have)
			assert.Equal(t, *feOne, v)
		})
	}
}

func TestBytesBigEquivalence(t *testing.T) {
	f := func(in [32]byte, fe, fe1 Element) bool {
		if _, err := fe.SetBytes(in[:]); err != nil {
			return false
		}

		in[len(in)-1] &= (1 << 7) - 1
		slices.Reverse(in[:])
		fe1.fromBig(new(big.Int).SetBytes(in[:]))

		if fe != fe1 {
			return false
		}

		buf := fe1.toBig().FillBytes(make([]byte, 32))
		slices.Reverse(buf)

		return bytes.Equal(fe.Bytes(), buf) && isInBounds(&fe) && isInBounds(&fe1)
	}

	assert.NoError(t, quick.Check(f, nil))
}

func TestDecimalConstants(t *testing.T) {
	expected := new(Element).fromDecimal("19681161376707505956807079304988542015446066515923890162744021073123829784752")

	assert.Equal(t, 1, sqrtM1.Equal(expected))
}

func TestConsistency(t *testing.T) {
	testCases := []struct {
		name string
		have *Element
	}{
		{"ShouldSquareOnes", &Element{1, 1, 1, 1, 1}},
		{"ShouldSquareRandom", randomElement(t)},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, new(Element).Multiply(tc.have, tc.have), new(Element).Square(tc.have))
		})
	}
}

func TestEqual(t *testing.T) {
	x, y := Element{1, 1, 1, 1, 1}, Element{5, 4, 3, 2, 1}

	assert.Equal(t, 1, x.Equal(&x))
	assert.Equal(t, 0, x.Equal(&y))
}

func TestInvert(t *testing.T) {
	testCases := []struct {
		name     string
		have     *Element
		expected *Element
	}{
		{"ShouldInvertOnes", &Element{1, 1, 1, 1, 1}, feOne},
		{"ShouldInvertRandom", randomElement(t), feOne},
		{"ShouldInvertZeroToZero", feZero, feZero},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			inverse := new(Element)

			assert.Same(t, inverse, inverse.Invert(tc.have))
			assert.Equal(t, tc.expected, new(Element).Multiply(tc.have, inverse).reduce())
		})
	}

	assert.Equal(t, 1, new(Element).Invert(feZero).Equal(feZero))
}

func TestSelectSwap(t *testing.T) {
	a := Element{358744748052810, 1691584618240980, 977650209285361, 1429865912637724, 560044844278676}
	b := Element{84926274344903, 473620666599931, 365590438845504, 1028470286882429, 2146499180330972}

	var c, d Element

	c.Select(&a, &b, 1)
	d.Select(&a, &b, 0)

	assert.Equal(t, a, c)
	assert.Equal(t, b, d)

	c.Swap(&d, 0)

	assert.Equal(t, a, c)
	assert.Equal(t, b, d)

	c.Swap(&d, 1)

	assert.Equal(t, b, c)
	assert.Equal(t, a, d)
}

func TestMult32(t *testing.T) {
	f := func(x Element, y uint32) bool {
		t1 := new(Element).Mult32(&x, y)
		t2 := new(Element).Multiply(&x, &Element{l0: uint64(y)})

		return t1.Equal(t2) == 1 && isInBounds(t1) && isInBounds(t2)
	}

	assert.NoError(t, quick.Check(f, quickCheckConfig(1024)))
}

func TestSqrtRatio(t *testing.T) {
	testCases := []struct {
		name      string
		u, v      string
		wasSquare int
		expected  string
	}{
		{"ShouldReturnZeroForZeroOverZero", "0000000000000000000000000000000000000000000000000000000000000000", "0000000000000000000000000000000000000000000000000000000000000000", 1, "0000000000000000000000000000000000000000000000000000000000000000"},
		{"ShouldReturnZeroForZeroOverOne", "0000000000000000000000000000000000000000000000000000000000000000", "0100000000000000000000000000000000000000000000000000000000000000", 1, "0000000000000000000000000000000000000000000000000000000000000000"},
		{"ShouldNotBeSquareForOneOverZero", "0100000000000000000000000000000000000000000000000000000000000000", "0000000000000000000000000000000000000000000000000000000000000000", 0, "0000000000000000000000000000000000000000000000000000000000000000"},
		{"ShouldNotBeSquareForTwo", "0200000000000000000000000000000000000000000000000000000000000000", "0100000000000000000000000000000000000000000000000000000000000000", 0, "3c5ff1b5d8e4113b871bd052f9e7bcd0582804c266ffb2d4f4203eb07fdb7c54"},
		{"ShouldReturnTwoForFour", "0400000000000000000000000000000000000000000000000000000000000000", "0100000000000000000000000000000000000000000000000000000000000000", 1, "0200000000000000000000000000000000000000000000000000000000000000"},
		{"ShouldReturnHalfForQuarter", "0100000000000000000000000000000000000000000000000000000000000000", "0400000000000000000000000000000000000000000000000000000000000000", 1, "f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff3f"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			u, err := new(Element).SetBytes(decodeHex(tc.u))
			require.NoError(t, err)

			v, err := new(Element).SetBytes(decodeHex(tc.v))
			require.NoError(t, err)

			have, wasSquare := new(Element).SqrtRatio(u, v)

			assert.Equal(t, tc.expected, hex.EncodeToString(have.Bytes()))
			assert.Equal(t, tc.wasSquare, wasSquare)
		})
	}
}

func TestSquareN(t *testing.T) {
	f := func(x Element) bool {
		for _, n := range []int{1, 2, 5, 10, 15, 50, 120} {
			have, expected := new(Element).SquareN(&x, n), new(Element).Set(&x)

			for range n {
				expected.Square(expected)
			}

			if have.Equal(expected) != 1 || !isInBounds(have) {
				return false
			}
		}

		return true
	}

	assert.NoError(t, quick.Check(f, quickCheckConfig(1024)))
}

func (v Element) String() string {
	return hex.EncodeToString(v.Bytes())
}

func (Element) Generate(rand *mathrand.Rand, size int) reflect.Value {
	if rand.Intn(2) == 0 {
		return reflect.ValueOf(generateWeirdFieldElement(rand))
	}

	return reflect.ValueOf(generateFieldElement(rand))
}

func (v *Element) fromBig(n *big.Int) *Element {
	if n.BitLen() > 32*8 {
		panic("edwards25519: invalid field element input size")
	}

	buf := make([]byte, 0, 32)

	for _, word := range n.Bits() {
		for i := 0; i < bits.UintSize; i += 8 {
			if len(buf) >= cap(buf) {
				break
			}

			buf = append(buf, byte(word))
			word >>= 8
		}
	}

	if _, err := v.SetBytes(buf[:32]); err != nil {
		panic(err)
	}

	return v
}

func (v *Element) fromDecimal(s string) *Element {
	n, ok := new(big.Int).SetString(s, 10)
	if !ok {
		panic("not a valid decimal: " + s)
	}

	return v.fromBig(n)
}

func (v *Element) toBig() *big.Int {
	buf := v.Bytes()

	words := make([]big.Word, 32*8/bits.UintSize)
	for n := range words {
		for i := 0; i < bits.UintSize; i += 8 {
			if len(buf) == 0 {
				break
			}

			words[n] |= big.Word(buf[0]) << big.Word(i)
			buf = buf[1:]
		}
	}

	return new(big.Int).SetBits(words)
}

func quickCheckConfig(slowScale int) *quick.Config {
	cfg := new(quick.Config)

	if !testing.Short() {
		cfg.MaxCountScale = float64(slowScale)
	}

	return cfg
}

func generateFieldElement(rand *mathrand.Rand) Element {
	const maskLow52Bits = (1 << 52) - 1

	return Element{
		rand.Uint64() & maskLow52Bits,
		rand.Uint64() & maskLow52Bits,
		rand.Uint64() & maskLow52Bits,
		rand.Uint64() & maskLow52Bits,
		rand.Uint64() & maskLow52Bits,
	}
}

func generateWeirdFieldElement(rand *mathrand.Rand) Element {
	return Element{
		weirdLimbs52[rand.Intn(len(weirdLimbs52))],
		weirdLimbs51[rand.Intn(len(weirdLimbs51))],
		weirdLimbs51[rand.Intn(len(weirdLimbs51))],
		weirdLimbs51[rand.Intn(len(weirdLimbs51))],
		weirdLimbs51[rand.Intn(len(weirdLimbs51))],
	}
}

func isInBounds(x *Element) bool {
	return bits.Len64(x.l0) <= 52 &&
		bits.Len64(x.l1) <= 52 &&
		bits.Len64(x.l2) <= 52 &&
		bits.Len64(x.l3) <= 52 &&
		bits.Len64(x.l4) <= 52
}

func randomElement(t *testing.T) *Element {
	t.Helper()

	var b [32]byte

	_, err := rand.Read(b[:])
	require.NoError(t, err)

	v, err := new(Element).SetBytes(b[:])
	require.NoError(t, err)

	return v
}

func decodeHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}

	return b
}
