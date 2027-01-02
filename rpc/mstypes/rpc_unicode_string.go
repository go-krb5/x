// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package mstypes

import (
	"fmt"
	"math"
	"unicode/utf16"
)

// RPCUnicodeString implements https://msdn.microsoft.com/en-us/library/cc230365.aspx
//
// MS-DTYP §2.3.10 (MUST / PARTIAL): the lengths have to agree with the buffer. An odd Length is rounded down instead of
// refused, and a buffer that ends with NUL isn't refused.
type RPCUnicodeString struct {
	Length        uint16 // The length, in bytes, of the string pointed to by the Buffer member, not including the terminating null character if any. The length MUST be a multiple of 2. The length SHOULD equal the entire size of the Buffer, in which case there is no terminating null character. Any method that accesses this structure MUST use the Length specified instead of relying on the presence or absence of a null character.
	MaximumLength uint16 // The maximum size, in bytes, of the string pointed to by Buffer. The size MUST be a multiple of 2. If not, the size MUST be decremented by 1 prior to use. This value MUST not be less than Length.
	Value         string `ndr:"pointer,conformant,varying,size_is:MaximumLength/2,length_is:Length/2"`
}

// String returns the RPCUnicodeString string value.
func (r *RPCUnicodeString) String() string {
	return r.Value
}

// NewRPCUnicodeString returns the RPCUnicodeString of a string, with the lengths that its encoding requires. It returns
// an error if the string is longer than the lengths can express.
//
// MS-DTYP §2.3.10 (MUST / FULL): both lengths are the size of the buffer, which is a multiple of 2. A terminator is
// only there if the string has one.
// ASVS v5.0.0-1.4.2 (L2 / FULL): a string which is too long for the lengths is refused.
func NewRPCUnicodeString(s string) (RPCUnicodeString, error) {
	n := 2 * len(utf16.Encode([]rune(s)))
	if n > math.MaxUint16 {
		return RPCUnicodeString{}, fmt.Errorf("string of %d bytes is too long for an RPC_UNICODE_STRING", n)
	}

	return RPCUnicodeString{Length: uint16(n), MaximumLength: uint16(n), Value: s}, nil
}
