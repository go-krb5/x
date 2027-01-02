// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package edwards25519

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestMultByCofactor(t *testing.T) {
	eight, _ := new(Scalar).SetCanonicalBytes(append([]byte{8}, make([]byte, 31)...))

	testCases := []struct {
		name     string
		have     *Point
		expected *Point
	}{
		{"ShouldMultiplyGenerator", B, new(Point).ScalarBaseMult(eight)},
		{"ShouldMultiplyPoint", dalekScalarBasepoint, new(Point).ScalarMult(eight, dalekScalarBasepoint)},
		{"ShouldMultiplyPointWithOtherZ", new(Point).Add(dalekScalarBasepoint, B), new(Point).ScalarMult(eight, new(Point).Add(dalekScalarBasepoint, B))},
		{"ShouldKeepIdentity", I, I},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			p := new(Point)

			assert.Same(t, p, p.MultByCofactor(tc.have))
			assert.Equal(t, 1, p.Equal(tc.expected))
			checkOnCurve(t, p)
		})
	}
}

func TestMultByCofactorShouldRemoveSmallOrder(t *testing.T) {
	for _, tc := range smallOrderPoints {
		t.Run(tc.name, func(t *testing.T) {
			p := mustPoint(t, tc.have)

			sum := NewIdentityPoint()

			for range tc.order - 1 {
				assert.Equal(t, 0, sum.Add(sum, p).Equal(I))
			}

			assert.Equal(t, 1, sum.Add(sum, p).Equal(I))
			assert.Equal(t, 1, new(Point).MultByCofactor(p).Equal(I))

			mixed := new(Point).Add(B, p)

			assert.Equal(t, 1, new(Point).MultByCofactor(mixed).Equal(new(Point).MultByCofactor(B)))
			assert.Equal(t, 1, timesOrder(new(Point).MultByCofactor(mixed)).Equal(I))
		})
	}
}

func TestScalarShouldNotKeepDivisibilityByCofactor(t *testing.T) {
	const have = "f8ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"

	p := mustPoint(t, "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05")

	assert.Equal(t, 0, new(Point).ScalarMult(mustMultiplier(t, have), p).Equal(I))
	assert.Equal(t, 1, new(Point).ScalarMult(mustDividedByCofactor(t, have), new(Point).MultByCofactor(p)).Equal(I))
}
