// Copyright (c) 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.
//
// SPDX-License-Identifier: BSD-3-Clause

package edwards25519

import (
	"encoding/hex"
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/edwards25519/internal/field"
)

func TestGenerator(t *testing.T) {
	// RFC 8032 Section 5.1.
	assert.Equal(t, "1ad5258f602d56c9b2a7259560c72c695cdcd6fd31e2a4c0fe536ecdd3366921", hex.EncodeToString(B.x.Bytes()))
	assert.Equal(t, "5866666666666666666666666666666666666666666666666666666666666666", hex.EncodeToString(B.y.Bytes()))
	assert.Equal(t, 1, B.z.Equal(feOne))
	checkOnCurve(t, B)
}

func TestAddSubNegOnBasePoint(t *testing.T) {
	double := new(Point).fromP1xP1(new(projP1xP1).Double(new(projP2).FromP3(B)))
	negative := new(Point).Negate(B)

	testCases := []struct {
		name     string
		have     *Point
		expected *Point
	}{
		{"ShouldDouble", new(Point).Add(B, B), double},
		{"ShouldSubtractToIdentity", new(Point).Subtract(B, B), I},
		{"ShouldAddNegativeToIdentity", new(Point).Add(B, negative), I},
		{"ShouldSubtractNegative", new(Point).Subtract(B, negative), double},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, 1, tc.have.Equal(tc.expected))
			checkOnCurve(t, tc.have, tc.expected)
		})
	}
}

func TestComparable(t *testing.T) {
	assert.False(t, reflect.TypeFor[Point]().Comparable())
}

func TestNonCanonicalPoints(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected string
	}{
		{"ShouldReduceYOfOneWithSign", "0100000000000000000000000000000000000000000000000000000000000080", "0100000000000000000000000000000000000000000000000000000000000000"},
		{"ShouldReduceYOfPrimePlus1WithSign", "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "0100000000000000000000000000000000000000000000000000000000000000"},
		{"ShouldReduceYOfPrimeMinus1WithSign", "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
		{"ShouldReduceYOfPrime", "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "0000000000000000000000000000000000000000000000000000000000000000"},
		{"ShouldReduceYOfPrimeWithSign", "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "0000000000000000000000000000000000000000000000000000000000000080"},
		{"ShouldReduceYOfPrimePlus1", "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "0100000000000000000000000000000000000000000000000000000000000000"},
		{"ShouldReduceYOfPrimePlus3", "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "0300000000000000000000000000000000000000000000000000000000000000"},
		{"ShouldReduceYOfPrimePlus3WithSign", "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "0300000000000000000000000000000000000000000000000000000000000080"},
		{"ShouldReduceYOfPrimePlus4", "f1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "0400000000000000000000000000000000000000000000000000000000000000"},
		{"ShouldReduceYOfPrimePlus4WithSign", "f1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "0400000000000000000000000000000000000000000000000000000000000080"},
		{"ShouldReduceYOfPrimePlus5", "f2ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "0500000000000000000000000000000000000000000000000000000000000000"},
		{"ShouldReduceYOfPrimePlus5WithSign", "f2ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "0500000000000000000000000000000000000000000000000000000000000080"},
		{"ShouldReduceYOfPrimePlus6", "f3ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "0600000000000000000000000000000000000000000000000000000000000000"},
		{"ShouldReduceYOfPrimePlus6WithSign", "f3ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "0600000000000000000000000000000000000000000000000000000000000080"},
		{"ShouldReduceYOfPrimePlus9", "f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "0900000000000000000000000000000000000000000000000000000000000000"},
		{"ShouldReduceYOfPrimePlus9WithSign", "f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "0900000000000000000000000000000000000000000000000000000000000080"},
		{"ShouldReduceYOfPrimePlus10", "f7ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "0a00000000000000000000000000000000000000000000000000000000000000"},
		{"ShouldReduceYOfPrimePlus10WithSign", "f7ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "0a00000000000000000000000000000000000000000000000000000000000080"},
		{"ShouldReduceYOfPrimePlus14", "fbffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "0e00000000000000000000000000000000000000000000000000000000000000"},
		{"ShouldReduceYOfPrimePlus14WithSign", "fbffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "0e00000000000000000000000000000000000000000000000000000000000080"},
		{"ShouldReduceYOfPrimePlus15", "fcffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "0f00000000000000000000000000000000000000000000000000000000000000"},
		{"ShouldReduceYOfPrimePlus15WithSign", "fcffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "0f00000000000000000000000000000000000000000000000000000000000080"},
		{"ShouldReduceYOfPrimePlus16", "fdffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "1000000000000000000000000000000000000000000000000000000000000000"},
		{"ShouldReduceYOfPrimePlus16WithSign", "fdffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "1000000000000000000000000000000000000000000000000000000000000080"},
		{"ShouldReduceYOfPrimePlus18", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "1200000000000000000000000000000000000000000000000000000000000000"},
		{"ShouldReduceYOfPrimePlus18WithSign", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "1200000000000000000000000000000000000000000000000000000000000080"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			p1, err := new(Point).SetBytes(decodeHex(tc.have))
			require.NoError(t, err)

			p2, err := new(Point).SetBytes(decodeHex(tc.expected))
			require.NoError(t, err)

			assert.Equal(t, 1, p1.Equal(p2))
			assert.Equal(t, tc.expected, hex.EncodeToString(p1.Bytes()))
			checkOnCurve(t, p1, p2)
		})
	}
}

func BenchmarkEncodingDecoding(b *testing.B) {
	p := new(Point).set(dalekScalarBasepoint)

	for b.Loop() {
		if _, err := p.SetBytes(p.Bytes()); err != nil {
			b.Fatal(err)
		}
	}
}

func checkOnCurve(t *testing.T, points ...*Point) {
	t.Helper()

	for i, p := range points {
		var xx, yy, zz, zzzz, lhs, rhs field.Element

		xx.Square(&p.x)
		yy.Square(&p.y)
		zz.Square(&p.z)
		zzzz.Square(&zz)

		lhs.Subtract(&yy, &xx).Multiply(&lhs, &zz)
		rhs.Multiply(d, &xx).Multiply(&rhs, &yy).Add(&rhs, &zzzz)
		assert.Equal(t, 1, lhs.Equal(&rhs), "point %d is not on the curve", i)

		lhs.Multiply(&p.x, &p.y)
		rhs.Multiply(&p.z, &p.t)
		assert.Equal(t, 1, lhs.Equal(&rhs), "point %d has an invalid T", i)
	}
}

func decodeHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}

	return b
}
