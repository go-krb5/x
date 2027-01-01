// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package ndr

import (
	"fmt"
	"reflect"
	"unicode/utf16"
)

func withStringMax(tag reflect.StructTag) reflect.StructTag {
	ndrTag := parseTags(tag)
	ndrTag.Values = append(ndrTag.Values, stringMaxValue)

	return ndrTag.StructTag()
}

func subStringTag(ndrTag tags) reflect.StructTag {
	if ndrTag.HasValue(TagNullTerminated) {
		return reflect.StructTag(subStringArrayTagNullTerminated)
	}

	return reflect.StructTag(subStringArrayTag)
}

func uint16SliceToString(a []uint16) string {
	if len(a) > 0 && a[len(a)-1] == 0 {
		a = a[:len(a)-1]
	}

	return string(utf16.Decode(a))
}

// C706 §14.3.4 (MUST / PARTIAL): strings have elements of two octets only. A missing terminator isn't refused, as the
// strings of MS-DTYP 2.3.10 have none.
// C706 §14.3.4.1 (MUST / PARTIAL): the offset and the actual count are before the elements. A string without any
// element isn't refused.
// C706 §14.3.4.2 (MUST / PARTIAL): the maximum count comes before those. A string without any element isn't refused.
func (dec *Decoder) readString(ndrTag tags) (string, error) { //nolint:gocyclo // One switch over the kinds of value.
	var (
		m   uint32
		err error
	)

	conformant := true

	switch {
	case ndrTag.HasValue(stringMaxValue):
		if m, err = dec.readUint32(); err != nil {
			return "", fmt.Errorf("could not read string max count: %v", err)
		}
	case ndrTag.HasValue(TagConformant):
		if m, err = dec.precedingMax(); err != nil {
			return "", err
		}
	default:
		conformant = false
	}

	if conformant {
		if err = dec.checkSize(ndrTag, m); err != nil {
			return "", err
		}
	}

	o, err := dec.readUint32()
	if err != nil {
		return "", fmt.Errorf("could not read string offset: %v", err)
	}

	s, err := dec.readUint32()
	if err != nil {
		return "", fmt.Errorf("could not read string actual count: %v", err)
	}
	// Windows rejects a string with an offset, which would otherwise place NUL code units before its characters.
	// MS-RPCE §3.1.1.5.3.2.1.10 (SHOULD / FULL): an offset that isn't zero is refused.
	if o != 0 {
		return "", Errorf("string offset %d is not zero", o)
	}

	// MS-RPCE §3.1.1.5.3.2.1.12 (MUST / FULL): a maximum count below the actual count is refused.
	if conformant && s > m {
		return "", Errorf("string actual count %d exceeds its max count %d", s, m)
	}

	if err = dec.checkVariance(ndrTag, o, s); err != nil {
		return "", err
	}

	n := int(s)
	if err := dec.checkAllocatable(reflect.TypeOf(uint16(0)), n); err != nil {
		return "", err
	}

	a := make([]uint16, n)
	for i := range a {
		if a[i], err = dec.readUint16(); err != nil {
			return "", fmt.Errorf("could not read string code unit %d: %v", i, err)
		}
	}

	// MS-DTYP §2.3.10 (MUST / FULL): the Length decides where the string ends. A NUL that it counts is part of the string,
	// as it doesn't count a terminator.
	if _, counted := ndrTag.Map[TagLengthIs]; counted && !ndrTag.HasValue(TagNullTerminated) && !dec.SkipConsistencyChecks {
		return string(utf16.Decode(a)), nil
	}

	return uint16SliceToString(a), nil
}

// MS-RPCE §2.2.4.4 (MUST / PARTIAL): in a conformant array each string has its own maximum count. In one that is only
// varying it isn't read.
func (dec *Decoder) readStringsArray(v reflect.Value, tag reflect.StructTag, def *[]deferedPtr) error {
	d, t := sliceDimensions(v.Type())
	ndrTag := parseTags(tag)

	var m []int

	sub := reflect.StructTag(subStringArrayTag)

	if ndrTag.HasValue(TagConformant) {
		for i := 0; i < d; i++ {
			n, err := dec.precedingMax()
			if err != nil {
				return err
			}

			if i == 0 {
				if err = dec.checkSize(ndrTag, n); err != nil {
					return err
				}
			}

			m = append(m, int(n))
		}

		if dec.CommonStringLength {
			// C706 14.3.5: the common max count of the strings. Each string carries its own offset and actual count.
			if _, err := dec.precedingMax(); err != nil {
				return err
			}
		} else {
			// MS-RPCE 2.2.4.4: each string is represented as it would be outside an array.
			sub = withStringMax(sub)
		}
	}

	var err error
	if ndrTag.HasValue(TagConformant) && !ndrTag.HasValue(TagVarying) {
		// C706 14.3.5: a non-varying array of strings carries no offsets or actual counts of its own.
		err = dec.fillStringElements(v, t, m, sub, def)
	} else {
		// length_is is for the array, and sub is for each string.
		err = dec.fillVaryingArray(v, sub, ndrTag, def)
	}

	if err != nil {
		return fmt.Errorf("could not read string array: %v", err)
	}

	return nil
}

func (dec *Decoder) fillStringElements(v reflect.Value, t reflect.Type, l []int, tag reflect.StructTag, def *[]deferedPtr) error {
	if len(l) == 1 {
		if err := dec.checkAllocatable(t, l[0]); err != nil {
			return err
		}
	} else if err := dec.checkDimensions(l, dec.remaining()); err != nil {
		return err
	}

	v.Set(reflect.MakeSlice(v.Type(), l[0], l[0]))
	makeSubSlices(v, l[1:])
	dec.ensureAlignment(typeAlignment(t, tag))

	return forEachIndex(nil, l, func(p []int) error {
		if err := dec.fill(indexValue(v, p), tag, def); err != nil {
			return fmt.Errorf("could not fill index %v of string array: %v", p, err)
		}

		return nil
	})
}
