// Copyright (c) 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.
//
// SPDX-License-Identifier: BSD-3-Clause

package edwards25519

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestLookupTables(t *testing.T) {
	var (
		proj   projLookupTable
		affine affineLookupTable
	)

	proj.FromP3(B)
	affine.FromP3(B)

	for x := int8(-8); x <= 8; x++ {
		expected := NewIdentityPoint()

		for range max(x, -x) {
			expected.Add(expected, B)
		}

		if x < 0 {
			expected.Negate(expected)
		}

		var (
			projEntry   projCached
			affineEntry affineCached
			result      projP1xP1
		)

		proj.SelectInto(&projEntry, x)
		affine.SelectInto(&affineEntry, x)

		assert.Equal(t, 1, new(Point).fromP1xP1(result.Add(I, &projEntry)).Equal(expected), "entry %d", x)
		assert.Equal(t, 1, new(Point).fromP1xP1(result.AddAffine(I, &affineEntry)).Equal(expected), "entry %d", x)
	}
}
