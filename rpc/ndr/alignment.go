// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package ndr

import "reflect"

// NDR alignment of constructed types, per C706 section 14.3.2.
//
// A structure is aligned in the octet stream to the largest of the alignments
// of the fields it contains, with an alignment gap preceding it so that its
// first field lands on that boundary. Arrays and unions are NOT aligned in the
// octet stream themselves, as C706 is explicit that "the above definitions of
// union alignment and array alignment apply only to the calculation the NDR
// alignment of a structure and do not apply to the actual NDR alignment of a
// union or an array", but their alignments do contribute to the alignment of a
// structure that contains them.

// C706 §14.3.2 (INFO / PARTIAL): the alignment of a structure is the largest one of its members. A Go structure that is
// only a union is aligned in the same way, although NDR doesn't align a union itself.
func typeAlignment(t reflect.Type, tag reflect.StructTag) int {
	ndrTag := parseTags(tag)
	if ndrTag.HasValue(TagPointer) {
		// "Pointer alignment is always modulo 4.".
		return SizePtr
	}

	if ndrTag.HasValue(TagEnum) {
		// An enumerated type is a signed short.
		return SizeEnum
	}

	return alignmentOf(t)
}

// C706 §14.2.2 (INFO / FULL): a primitive type is aligned to its size.
func alignmentOf(t reflect.Type) int {
	if t == nil {
		return 1
	}

	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}

	switch t.Kind() {
	case reflect.Bool, reflect.Uint8, reflect.Int8:
		return SizeUint8
	case reflect.Uint16, reflect.Int16:
		return SizeUint16
	case reflect.Uint32, reflect.Int32, reflect.Float32:
		return SizeUint32
	case reflect.Uint64, reflect.Int64, reflect.Float64:
		return SizeUint64
	case reflect.String:
		// A string is an array of uint16 preceded by unsigned long size
		// information, so its alignment is max(2, 4).
		return SizeUint32
	case reflect.Struct:
		// The largest of the alignments of the fields it contains. For a union
		// this naturally covers the discriminant and every arm, which is the
		// union alignment C706 defines for this purpose.
		a := 1

		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			if n := typeAlignment(f.Type, f.Tag); n > a {
				a = n
			}
		}

		return a
	case reflect.Array:
		// A fixed array carries no size information, so its alignment is that
		// of the element type.
		return alignmentOf(t.Elem())
	case reflect.Slice:
		if isRawBytes(t) {
			// Raw bytes are copied verbatim with no size information.
			return SizeUint8
		}
		// Conformant, varying and conformant varying arrays, and pipes, all
		// carry unsigned long size information.
		if a := alignmentOf(t.Elem()); a > SizeUint32 {
			return a
		}

		return SizeUint32
	}

	return 1
}

func isRawBytes(t reflect.Type) bool {
	return t.Kind() == reflect.Slice && t.Elem().Kind() == reflect.Uint8 &&
		t.Implements(reflect.TypeOf(new(RawBytes)).Elem())
}
