// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package ndr

import (
	"fmt"
	"reflect"
)

// MS-RPCE §2.2.4.8 (MUST / FULL): the discriminant is written as a field and again as the first part of the union.
func (enc *Encoder) isUnion(field reflect.Value, tag reflect.StructTag) (r reflect.Value, err error) {
	ndrTag := parseTags(tag)
	if !ndrTag.HasValue(TagUnionTag) {
		return
	}

	r = field
	// For a non-encapsulated union, the discriminant is marshalled into the
	// transmitted data stream twice: once here, before the union, and once as
	// the discriminant field itself. Both copies share the discriminant's
	// representation, so an enum discriminant occupies two octets.
	if !ndrTag.HasValue(TagEncapsulated) {
		if err = enc.fill(r, discriminantTag(ndrTag), &[]deferedPtr{}); err != nil {
			return r, fmt.Errorf("could not write union discriminant: %v", err)
		}
	}

	return
}
