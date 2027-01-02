// Copyright (c) 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.
//
// SPDX-License-Identifier: BSD-3-Clause

package field

import (
	"testing"
	"testing/quick"

	"github.com/stretchr/testify/assert"
)

func TestAliasing(t *testing.T) {
	testCases := []struct {
		name    string
		oneArg  func(v, x *Element) *Element
		twoArgs func(v, x, y *Element) *Element
	}{
		{name: "ShouldAbsolute", oneArg: (*Element).Absolute},
		{name: "ShouldInvert", oneArg: (*Element).Invert},
		{name: "ShouldNegate", oneArg: (*Element).Negate},
		{name: "ShouldSet", oneArg: (*Element).Set},
		{name: "ShouldSquare", oneArg: (*Element).Square},
		{
			name: "ShouldSquareN",
			oneArg: func(v, x *Element) *Element {
				return v.SquareN(x, 10)
			},
		},
		{name: "ShouldPow22523", oneArg: (*Element).Pow22523},
		{
			name: "ShouldMult32",
			oneArg: func(v, x *Element) *Element {
				return v.Mult32(x, 0xffffffff)
			},
		},
		{name: "ShouldMultiply", twoArgs: (*Element).Multiply},
		{name: "ShouldAdd", twoArgs: (*Element).Add},
		{name: "ShouldSubtract", twoArgs: (*Element).Subtract},
		{
			name: "ShouldSqrtRatio",
			twoArgs: func(v, x, y *Element) *Element {
				r, _ := v.SqrtRatio(x, y)
				return r
			},
		},
		{
			name: "ShouldSelect0",
			twoArgs: func(v, x, y *Element) *Element {
				return v.Select(x, y, 0)
			},
		},
		{
			name: "ShouldSelect1",
			twoArgs: func(v, x, y *Element) *Element {
				return v.Select(x, y, 1)
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.oneArg != nil {
				assert.NoError(t, quick.Check(checkAliasingOneArg(tc.oneArg), quickCheckConfig(256)))
			} else {
				assert.NoError(t, quick.Check(checkAliasingTwoArgs(tc.twoArgs), quickCheckConfig(256)))
			}
		})
	}
}

func checkAliasingOneArg(f func(v, x *Element) *Element) func(v, x Element) bool {
	return func(v, x Element) bool {
		x1, v1 := x, x
		if out := f(&v, &x); out != &v || !isInBounds(out) {
			return false
		}

		if out := f(&v1, &v1); out != &v1 || v1 != v {
			return false
		}

		return x == x1
	}
}

func checkAliasingTwoArgs(f func(v, x, y *Element) *Element) func(v, x, y Element) bool {
	return func(v, x, y Element) bool {
		x1, y1, v1 := x, y, Element{}
		if out := f(&v, &x, &y); out != &v || !isInBounds(out) {
			return false
		}

		v1 = x
		if out := f(&v1, &v1, &y); out != &v1 || v1 != v {
			return false
		}

		v1 = y
		if out := f(&v1, &x, &v1); out != &v1 || v1 != v {
			return false
		}

		if out := f(&v, &x, &x); out != &v {
			return false
		}

		v1 = x
		if out := f(&v1, &v1, &x); out != &v1 || v1 != v {
			return false
		}

		v1 = x
		if out := f(&v1, &x, &v1); out != &v1 || v1 != v {
			return false
		}

		v1 = x
		if out := f(&v1, &v1, &v1); out != &v1 || v1 != v {
			return false
		}

		return x == x1 && y == y1
	}
}
