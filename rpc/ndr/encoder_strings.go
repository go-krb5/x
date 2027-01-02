// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package ndr

import (
	"fmt"
	"reflect"
	"unicode/utf16"
)

// C706 §14.3.4 (MUST / PARTIAL): the terminator is only written with the tag nullterminated, as the strings of MS-DTYP
// 2.3.10 have none.
func stringToUint16Slice(s string, nullTerminated bool) []uint16 {
	u := utf16.Encode([]rune(s))
	if nullTerminated {
		u = append(u, 0)
	}

	return u
}

func stringUTF16Len(s string, nullTerminated bool) int {
	return len(stringToUint16Slice(s, nullTerminated))
}

func maxStringUTF16Len(v reflect.Value, nullTerminated bool) int {
	switch v.Kind() {
	case reflect.String:
		return stringUTF16Len(v.String(), nullTerminated)
	case reflect.Slice, reflect.Array:
		m := 0
		for i := 0; i < v.Len(); i++ {
			if n := maxStringUTF16Len(v.Index(i), nullTerminated); n > m {
				m = n
			}
		}

		return m
	default:
		return 0
	}
}

func (enc *Encoder) writeVaryingString(s string, nullTerminated bool) error {
	a := reflect.ValueOf(stringToUint16Slice(s, nullTerminated))

	var t reflect.StructTag

	return enc.writeUniDimensionalVaryingArray(a, t, &[]deferedPtr{})
}

func (enc *Encoder) writeConformantVaryingString(s string, nullTerminated bool) error {
	a := reflect.ValueOf(stringToUint16Slice(s, nullTerminated))

	var t reflect.StructTag

	return enc.writeUniDimensionalConformantVaryingArray(a, t, &[]deferedPtr{})
}

// MS-RPCE §2.2.4.4 (MUST / PARTIAL): in a conformant array each string has its own maximum count. In one that is only
// varying it has none.
func (enc *Encoder) writeStringsArray(v reflect.Value, tag reflect.StructTag, def *[]deferedPtr) error {
	d, t := sliceDimensions(v.Type())

	ndrTag := parseTags(tag)
	if ndrTag.HasValue(TagConformant) {
		// The per-dimension max counts and any common string max were hoisted
		// to the front of the structure; consume them.
		n := d
		if enc.CommonStringLength {
			n++
		}

		for i := 0; i < n; i++ {
			if err := enc.precedingMax(); err != nil {
				return err
			}
		}
	}

	tag = subStringTag(ndrTag)
	if ndrTag.HasValue(TagConformant) && !enc.CommonStringLength {
		// MS-RPCE 2.2.4.4: each string is represented as it would be outside an array.
		tag = withStringMax(tag)
	}

	if ndrTag.HasValue(TagConformant) && !ndrTag.HasValue(TagVarying) {
		// C706 14.3.5: a non-varying array of strings carries no offsets or actual counts of its own.
		enc.ensureAlignment(typeAlignment(t, tag))

		return forEachIndex(nil, sliceDimLengths(v, d), func(p []int) error {
			if err := enc.fill(indexValue(v, p), tag, def); err != nil {
				return fmt.Errorf("could not write index %v of string array: %v", p, err)
			}

			return nil
		})
	}

	if err := enc.writeVaryingArray(v, tag, def); err != nil {
		return fmt.Errorf("could not write string array: %v", err)
	}

	return nil
}
