// Copyright (c) 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.
//
// SPDX-License-Identifier: BSD-3-Clause

package edwards25519

import (
	"testing"
	"testing/quick"

	"github.com/stretchr/testify/assert"
)

func TestScalarMultSmallScalars(t *testing.T) {
	testCases := []struct {
		name     string
		have     *Scalar
		expected *Point
	}{
		{"ShouldMultiplyByZero", new(Scalar), I},
		{"ShouldMultiplyByOne", scOne, B},
		{"ShouldMultiplyByMinusOne", scMinusOne, new(Point).Negate(B)},
		{"ShouldMatchDalek", dalekScalar, dalekScalarBasepoint},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			p, q := new(Point).ScalarMult(tc.have, B), new(Point).ScalarBaseMult(tc.have)

			assert.Equal(t, 1, p.Equal(tc.expected))
			assert.Equal(t, 1, q.Equal(tc.expected))
			checkOnCurve(t, p, q)
		})
	}
}

func TestScalarMultDistributesOverAdd(t *testing.T) {
	f := func(x, y Scalar) bool {
		var (
			z              Scalar
			p, q, r, check Point
		)

		z.add(&x, &y)
		p.ScalarMult(&x, B)
		q.ScalarMult(&y, B)
		r.ScalarMult(&z, B)
		check.Add(&p, &q)
		checkOnCurve(t, &p, &q, &r, &check)

		return check.Equal(&r) == 1
	}

	assert.NoError(t, quick.Check(f, quickCheckConfig(32)))
}

func TestScalarMultNonIdentityPoint(t *testing.T) {
	f := func(x Scalar) bool {
		p, q := NewGeneratorPoint(), NewGeneratorPoint()

		p.ScalarMult(&x, B)
		q.ScalarBaseMult(&x)
		checkOnCurve(t, p, q)

		return p.Equal(q) == 1
	}

	assert.NoError(t, quick.Check(f, quickCheckConfig(32)))
}

func TestScalarMultMatchesBaseMult(t *testing.T) {
	f := func(x Scalar) bool {
		var p, q Point

		p.ScalarMult(&x, B)
		q.ScalarBaseMult(&x)
		checkOnCurve(t, &p, &q)

		return p.Equal(&q) == 1
	}

	assert.NoError(t, quick.Check(f, quickCheckConfig(32)))
}

func TestBasepointTableGeneration(t *testing.T) {
	p := NewGeneratorPoint()

	for i, expected := range basepointTable() {
		var table affineLookupTable

		table.FromP3(p)
		assert.Equal(t, expected, table, "table %d", i)

		double, result := new(projP2).FromP3(p), new(projP1xP1)

		for range 7 {
			double.FromP1xP1(result.Double(double))
		}

		p.fromP1xP1(result.Double(double))
		checkOnCurve(t, p)
	}
}

func BenchmarkScalarBaseMult(b *testing.B) {
	var p Point

	for b.Loop() {
		p.ScalarBaseMult(dalekScalar)
	}
}

func BenchmarkScalarMult(b *testing.B) {
	var p Point

	for b.Loop() {
		p.ScalarMult(dalekScalar, B)
	}
}
