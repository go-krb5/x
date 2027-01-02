// Copyright (c) 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.
//
// SPDX-License-Identifier: BSD-3-Clause

package field

import "testing"

func BenchmarkAdd(b *testing.B) {
	x := new(Element).One()
	y := new(Element).Add(x, x)

	for b.Loop() {
		x.Add(x, y)
	}
}

func BenchmarkMultiply(b *testing.B) {
	x := new(Element).One()
	y := new(Element).Add(x, x)

	for b.Loop() {
		x.Multiply(x, y)
	}
}

func BenchmarkSquare(b *testing.B) {
	x := new(Element).Add(feOne, feOne)

	for b.Loop() {
		x.Square(x)
	}
}

func BenchmarkInvert(b *testing.B) {
	x := new(Element).Add(feOne, feOne)

	for b.Loop() {
		x.Invert(x)
	}
}

func BenchmarkMult32(b *testing.B) {
	x := new(Element).One()

	for b.Loop() {
		x.Mult32(x, 0xaa42aa42)
	}
}

func BenchmarkBytes(b *testing.B) {
	x := new(Element).One()

	for b.Loop() {
		x.Bytes()
	}
}
