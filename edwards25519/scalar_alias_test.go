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

func TestScalarAliasing(t *testing.T) {
	testCases := []struct {
		name string
		have func(v, x, y *Scalar) *Scalar
	}{
		{"ShouldMultiply", (*Scalar).multiply},
		{"ShouldAdd", (*Scalar).add},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := func(v, x, y Scalar) bool {
				return checkScalarAliasing(tc.have, v, x, y) && checkScalarAliasing(tc.have, v, x, x)
			}

			assert.NoError(t, quick.Check(f, quickCheckConfig(32)))
		})
	}
}

func checkScalarAliasing(f func(v, x, y *Scalar) *Scalar, v, x, y Scalar) bool {
	x1, y1 := x, y

	if out := f(&v, &x, &y); out != &v || !isReduced(out.Bytes()) {
		return false
	}

	v1 := x
	if out := f(&v1, &v1, &y); out != &v1 || v1 != v {
		return false
	}

	v1 = y
	if out := f(&v1, &x, &v1); out != &v1 || v1 != v {
		return false
	}

	if x == y {
		v1 = x
		if out := f(&v1, &v1, &v1); out != &v1 || v1 != v {
			return false
		}
	}

	return x == x1 && y == y1
}
