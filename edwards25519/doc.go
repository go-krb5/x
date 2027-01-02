// Copyright (c) 2021 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.
//
// SPDX-License-Identifier: BSD-3-Clause

// Package edwards25519 implements group logic for the twisted Edwards curve
//
//	-x^2 + y^2 = 1 + -(121665/121666)*x^2*y^2
//
// This is better known as the Edwards curve equivalent to Curve25519, and is
// the curve used by the Ed25519 signature scheme.
//
// It has the operations that SPAKE pre-authentication for Kerberos (RFC 9588)
// needs, which the Go standard library doesn't export. The protocol itself, its
// key derivation and its constants M and N are in github.com/go-krb5/krb5. Most
// users don't need this package, and should instead use [crypto/ed25519] for
// signatures and [crypto/ecdh] for Diffie-Hellman.
//
// Every operation with a [Scalar] or [Point] takes constant time, except that
// [Point.SetBytes] and [Scalar.SetCanonicalBytes] reveal whether the encoding is
// valid. Operations panic if an argument is a Point that was never set.
//
// # Upstream
//
// This is a fork of crypto/internal/fips140/edwards25519 and its field package
// from Go 1.27.5. The arithmetic is unchanged, so that it can be compared with
// later versions. These are all the differences:
//
//   - The field package is in an internal directory of this package.
//   - The assembly for amd64 (fe_amd64.s, fe_amd64.go and its generator) is left
//     out. The build constraint of fe_amd64_noasm.go is removed, so the generic
//     code is used on all platforms.
//   - The functions of crypto/internal/fips140deps/byteorder are replaced with
//     those of [encoding/binary], and those of crypto/internal/fips140/subtle and
//     crypto/internal/constanttime with those of [crypto/subtle], which are also
//     constant time.
//   - The import of crypto/internal/fips140/check is removed. It is for the
//     self-test of the Go Cryptographic Module, which this copy isn't part of.
//   - What is only for Ed25519 signatures is left out: VarTimeDoubleScalarBaseMult
//     with basepointNafTable, nafLookupTable5 and nafLookupTable8, and the methods
//     nonAdjacentForm, SetBytesWithClamping and MultiplyAdd of Scalar.
//   - What nothing uses after that is left out too: NewScalar, the methods Set,
//     Subtract, Negate and Equal of Scalar, the method fromP2 of Point, the method
//     Zero of projP2 and the method SubAffine of projP1xP1.
//   - The methods Set of Point, and Add and Multiply of Scalar, are only used
//     internally and are renamed to set, add and multiply.
//   - [Point.MultByCofactor] is added, in a file of its own.
//   - There is more documentation, including the references to specifications. The
//     files have SPDX license identifiers.
//   - The tests use testify, and those of what is left out are removed.
package edwards25519
