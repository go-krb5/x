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
	if o != 0 {
		return "", Errorf("string offset %d is not zero", o)
	}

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

	// A NUL that length_is counts is part of the string, as a terminator is not counted. MS-DTYP 2.3.10.
	if _, counted := ndrTag.Map[TagLengthIs]; counted && !ndrTag.HasValue(TagNullTerminated) && !dec.SkipConsistencyChecks {
		return string(utf16.Decode(a)), nil
	}

	return uint16SliceToString(a), nil
}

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
