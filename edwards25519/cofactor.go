// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package edwards25519

// MultByCofactor sets v = 8 * p, and returns v.
//
// The curve has 8 times as many points as its prime-order subgroup, and [Point.SetBytes] accepts all of them. Such a
// point is the sum of one in the subgroup and one of small order, which has an order of 1, 2, 4 or 8. Multiplying by the
// cofactor 8 removes the latter, so the result is always in the subgroup. It is the identity if p is of small order.
//
// RFC 9588 Section 10.1 does this by choosing private scalars which are divisible by 8. A [Scalar] can't express that, as
// it is reduced modulo the order of the subgroup, so a peer could still learn something from a point of small order. For a
// private scalar of 8*k, set the Scalar to k and multiply the point by 8 with this method instead:
//
//	shared.MultByCofactor(peer)
//	shared.ScalarMult(k, shared)
//
// The public value has to be that of 8*k too, so the same applies to it after [Point.ScalarBaseMult]. An identity as the
// shared point means that the peer sent a point of small order.
//
// It is done in constant time. The receiver and the argument are allowed to alias.
//
// RFC7748 §7 (MAY / FULL): a point of small order becomes the identity, which the caller can detect with Equal.
func (v *Point) MultByCofactor(p *Point) *Point {
	checkInitialized(p)

	double := new(projP2).FromP3(p)
	result := new(projP1xP1).Double(double)

	for range 2 {
		double.FromP1xP1(result)
		result.Double(double)
	}

	return v.fromP1xP1(result)
}
