// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package ndr

import (
	"errors"
	"fmt"
	"reflect"
	"strconv"
)

func intFromTag(tag reflect.StructTag, key string) (int, error) {
	ndrTag := parseTags(tag)
	d := 1

	if n, ok := ndrTag.Map[key]; ok {
		i, err := strconv.Atoi(n)
		if err != nil {
			return d, fmt.Errorf("invalid dimensions tag [%s]: %v", n, err)
		}

		d = i
	}

	return d, nil
}

func parseDimensions(v reflect.Value) (l []int, tb reflect.Type) {
	if v.Kind() == reflect.Pointer {
		v = v.Elem()
	}

	t := v.Type()
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}

	if t.Kind() != reflect.Array && t.Kind() != reflect.Slice {
		return
	}

	l = append(l, v.Len())

	if t.Elem().Kind() == reflect.Array || t.Elem().Kind() == reflect.Slice {
		// contains array or slice.
		var m []int

		m, tb = parseDimensions(v.Index(0))
		l = append(l, m...)
	} else {
		tb = t.Elem()
	}

	return
}

func sliceDimensions(t reflect.Type) (d int, tb reflect.Type) {
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}

	if t.Kind() == reflect.Slice {
		d++

		var n int

		n, tb = sliceDimensions(t.Elem())
		d += n
	} else {
		tb = t
	}

	return
}

func makeSubSlices(v reflect.Value, l []int) {
	ty := v.Type().Elem()
	if ty.Kind() != reflect.Slice {
		return
	}

	for i := 0; i < v.Len(); i++ {
		s := reflect.MakeSlice(ty, l[0], l[0]) //nolint:gosec // The bounds were checked before.
		v.Index(i).Set(s)
		// Are there more sub dimensions?
		if len(l) > 1 {
			makeSubSlices(v.Index(i), l[1:])
		}
	}
}

// C706 §14.3.3.5 (INFO / FULL): the last dimension varies fastest.
func forEachIndex(base, l []int, f func(p []int) error) error {
	for _, n := range l {
		if n < 1 {
			return nil
		}
	}

	if base == nil {
		base = make([]int, len(l))
	}
	// Elements are visited in row-major order, the last dimension varying fastest, which is the order NDR
	// transmits them. One index is reused between calls so that no memory is allocated per element.
	p := make([]int, len(l))
	copy(p, base)

	for {
		if err := f(p); err != nil {
			return err
		}

		i := len(l) - 1
		for ; i >= 0; i-- {
			p[i]++
			if p[i] < base[i]+l[i] {
				break
			}

			p[i] = base[i]
		}

		if i < 0 {
			return nil
		}
	}
}

func indexValue(v reflect.Value, p []int) reflect.Value {
	for _, i := range p {
		v = v.Index(i)
	}

	return v
}

func (dec *Decoder) precedingMax() (uint32, error) {
	if len(dec.conformantMax) == 0 {
		return 0, errors.New("no hoisted conformant max count available: this arrangement of conformant arrays is not supported")
	}

	m := dec.conformantMax[0]
	dec.conformantMax = dec.conformantMax[1:]

	return m, nil
}

// C706 §14.3.3.1 (INFO / FULL): the elements have no count before them.
// C706 §14.3.3.6 (INFO / FULL): the elements have no counts before them, whatever the number of dimensions.
// MS-RPCE §2.2.4.4 (MUST / PARTIAL): the strings in a fixed array are always read as varying ones. The maximum count
// that each conformant string would have isn't read, so such an array is misread.
func (dec *Decoder) fillFixedArray(v reflect.Value, tag reflect.StructTag, def *[]deferedPtr) error {
	l, t := parseDimensions(v)
	if t.Kind() == reflect.String {
		tag = reflect.StructTag(subStringArrayTag)
	}

	if len(l) < 1 {
		return errors.New("could not establish dimensions of fixed array")
	}

	if len(l) == 1 {
		err := dec.fillUniDimensionalFixedArray(v, tag, def)
		if err != nil {
			return fmt.Errorf("could not fill uni-dimensional fixed array: %v", err)
		}

		return nil
	}
	// Fixed array is multidimensional.
	return forEachIndex(nil, l[:len(l)-1], func(p []int) error {
		// fill with the last dimension array.
		if err := dec.fillUniDimensionalFixedArray(indexValue(v, p), tag, def); err != nil {
			return fmt.Errorf("could not fill dimension %v of multi-dimensional fixed array: %v", p, err)
		}

		return nil
	})
}

func (dec *Decoder) fillUniDimensionalFixedArray(v reflect.Value, tag reflect.StructTag, def *[]deferedPtr) error {
	for i := 0; i < v.Len(); i++ {
		err := dec.fill(v.Index(i), tag, def)
		if err != nil {
			return fmt.Errorf("could not fill index %d of fixed array: %v", i, err)
		}
	}

	return nil
}

func (dec *Decoder) fillConformantArray(v reflect.Value, tag reflect.StructTag, def *[]deferedPtr) error {
	d, _ := sliceDimensions(v.Type())
	if d > 1 {
		err := dec.fillMultiDimensionalConformantArray(v, d, tag, def)
		if err != nil {
			return err
		}
	} else {
		err := dec.fillUniDimensionalConformantArray(v, tag, def)
		if err != nil {
			return err
		}
	}

	return nil
}

// C706 §14.3.3.2 (INFO / FULL): the maximum count is before the elements, or at the start of the structure.
func (dec *Decoder) fillUniDimensionalConformantArray(v reflect.Value, tag reflect.StructTag, def *[]deferedPtr) error {
	m, err := dec.precedingMax()
	if err != nil {
		return err
	}

	if err := dec.checkSize(parseTags(tag), m); err != nil {
		return err
	}

	n := int(m)
	if err := dec.checkAllocatable(v.Type().Elem(), n); err != nil {
		return err
	}
	// Array data is aligned to its element type even when no element follows, as MIDL generated stubs do.
	dec.ensureAlignment(typeAlignment(v.Type().Elem(), tag))

	a := reflect.MakeSlice(v.Type(), n, n)
	for i := 0; i < n; i++ {
		err := dec.fill(a.Index(i), tag, def)
		if err != nil {
			return fmt.Errorf("could not fill index %d of uni-dimensional conformant array: %v", i, err)
		}
	}

	v.Set(a)

	return nil
}

// C706 §14.3.3.7 (INFO / FULL): the maximum counts of all dimensions are before the elements.
// MS-RPCE §3.1.1.5.3.2.1.1 (SHOULD / PARTIAL): for several dimensions there is no size_is, so the counts are only
// compared to the data that is left.
func (dec *Decoder) fillMultiDimensionalConformantArray(v reflect.Value, d int, tag reflect.StructTag, def *[]deferedPtr) error {
	// Read the max size of each dimensions from the ndr stream.
	l := make([]int, d)
	for i := range l {
		m, err := dec.precedingMax()
		if err != nil {
			return err
		}

		l[i] = int(m)
	}
	// Every element of a conformant array is transmitted, so the octets
	// remaining are what justify them.
	if err := dec.checkDimensions(l, dec.remaining()); err != nil {
		return err
	}
	// Initialise size of slices
	//   Initialise the size of the 1st dimension
	ty := v.Type()
	v.Set(reflect.MakeSlice(ty, l[0], l[0]))
	// Initialise the size of the other dimensions recursively.
	makeSubSlices(v, l[1:])

	// Get all permutations of the indexes and go through each and fill.
	_, et := sliceDimensions(v.Type())
	dec.ensureAlignment(typeAlignment(et, tag))

	return forEachIndex(nil, l, func(p []int) error {
		if err := dec.fill(indexValue(v, p), tag, def); err != nil {
			return fmt.Errorf("could not fill index %v of slice: %v", p, err)
		}

		return nil
	})
}

func (dec *Decoder) fillVaryingArray(v reflect.Value, tag reflect.StructTag, counts tags, def *[]deferedPtr) error {
	d, t := sliceDimensions(v.Type())
	if d > 1 {
		err := dec.fillMultiDimensionalVaryingArray(v, t, d, tag, def)
		if err != nil {
			return err
		}
	} else {
		err := dec.fillUniDimensionalVaryingArray(v, tag, counts, def)
		if err != nil {
			return err
		}
	}

	return nil
}

// C706 §14.3.3.3 (INFO / FULL): the offset and the actual count are before the elements.
func (dec *Decoder) fillUniDimensionalVaryingArray(v reflect.Value, tag reflect.StructTag, counts tags, def *[]deferedPtr) error {
	o, err := dec.readUint32()
	if err != nil {
		return fmt.Errorf("could not read offset of uni-dimensional varying array: %v", err)
	}

	s, err := dec.readUint32()
	if err != nil {
		return fmt.Errorf("could not establish actual count of uni-dimensional varying array: %v", err)
	}

	if err := dec.checkVariance(counts, o, s); err != nil {
		return err
	}

	t := v.Type()
	// Total size of the array is the offset in the index being passed plus the actual count of elements being passed.
	// Both come from the stream, so the sum is computed in 64 bits: added as
	// uint32 it could wrap to a small length and silently truncate the array.
	n, err := dec.arrayBound(o, s)
	if err != nil {
		return err
	}
	// Only the actual count is transmitted; the offset region is allocated but
	// never read, so the two are bounded separately.
	if err := dec.checkAllocatable(t.Elem(), int(s)); err != nil {
		return err
	}

	if err := dec.checkUntransmitted(t.Elem(), n, int(s)); err != nil {
		return err
	}

	dec.ensureAlignment(typeAlignment(t.Elem(), tag))
	a := reflect.MakeSlice(t, n, n)
	// Populate the array starting at the offset specified.
	for i := int(o); i < n; i++ {
		err := dec.fill(a.Index(i), tag, def)
		if err != nil {
			return fmt.Errorf("could not fill index %d of uni-dimensional varying array: %v", i, err)
		}
	}

	v.Set(a)

	return nil
}

// C706 §14.3.3.8 (INFO / FULL): each dimension has a pair of an offset and an actual count.
func (dec *Decoder) fillMultiDimensionalVaryingArray(v reflect.Value, t reflect.Type, d int, tag reflect.StructTag, def *[]deferedPtr) error {
	// Read the offset and actual count of each dimensions from the ndr stream.
	o := make([]int, d)
	l := make([]int, d)
	c := make([]int, d)

	for i := range l {
		off, err := dec.readUint32()
		if err != nil {
			return fmt.Errorf("could not read offset of dimension %d: %v", i+1, err)
		}

		s, err := dec.readUint32()
		if err != nil {
			return fmt.Errorf("could not read size of dimension %d: %v", i+1, err)
		}

		if err = dec.checkVariance(tags{}, off, s); err != nil {
			return fmt.Errorf("dimension %d: %v", i+1, err)
		}

		if l[i], err = dec.arrayBound(off, s); err != nil {
			return fmt.Errorf("dimension %d: %v", i+1, err)
		}

		o[i] = int(off)
		c[i] = int(s)
	}
	// Offsets name elements allocated without appearing in the stream, so the
	// whole object buffer is the budget.
	if err := dec.checkDimensions(l, dec.objectBufferLen()); err != nil {
		return err
	}

	if err := dec.checkUntransmitted(t, product(l), product(c)); err != nil {
		return err
	}
	// Initialise size of slices
	//   Initialise the size of the 1st dimension
	ty := v.Type()
	v.Set(reflect.MakeSlice(ty, l[0], l[0]))
	// Initialise the size of the other dimensions recursively.
	makeSubSlices(v, l[1:])

	// Get all permutations of the indexes and go through each and fill.
	dec.ensureAlignment(typeAlignment(t, tag))
	// Only the elements from each dimension's offset for its actual count are transmitted.
	return forEachIndex(o, c, func(p []int) error {
		if err := dec.fill(indexValue(v, p), tag, def); err != nil {
			return fmt.Errorf("could not fill index %v of slice: %v", p, err)
		}

		return nil
	})
}

func (dec *Decoder) fillConformantVaryingArray(v reflect.Value, tag reflect.StructTag, def *[]deferedPtr) error {
	d, t := sliceDimensions(v.Type())
	if d > 1 {
		err := dec.fillMultiDimensionalConformantVaryingArray(v, t, d, tag, def)
		if err != nil {
			return err
		}
	} else {
		err := dec.fillUniDimensionalConformantVaryingArray(v, tag, def)
		if err != nil {
			return err
		}
	}

	return nil
}

// C706 §14.3.3.4 (INFO / FULL): the maximum count comes first, then the offset and the actual count.
func (dec *Decoder) fillUniDimensionalConformantVaryingArray(v reflect.Value, tag reflect.StructTag, def *[]deferedPtr) error {
	m, err := dec.precedingMax()
	if err != nil {
		return err
	}

	o, err := dec.readUint32()
	if err != nil {
		return fmt.Errorf("could not read offset of uni-dimensional conformant varying array: %v", err)
	}

	s, err := dec.readUint32()
	if err != nil {
		return fmt.Errorf("could not establish actual count of uni-dimensional conformant varying array: %v", err)
	}

	ndrTag := parseTags(tag)
	if err = dec.checkSize(ndrTag, m); err != nil {
		return err
	}

	if err = dec.checkVariance(ndrTag, o, s); err != nil {
		return err
	}

	// MS-RPCE §3.1.1.5.3.2.1.12 (MUST / FULL): a maximum count below the sum of the offset and the actual count is
	// refused, also with SkipConsistencyChecks.
	// ASVS v5.0.0-2.2.3 (L2 / FULL): the three counts have to agree.
	if uint64(m) < uint64(o)+uint64(s) {
		return errors.New("max count is less than the offset plus actual count")
	}

	t := v.Type()
	// The offset is the index of the first element transmitted and the actual
	// count is how many follow it, so the array spans offset+count and exactly
	// count elements are read. Sizing it to the count alone would read count
	// minus offset elements and leave the rest of the array data in the stream.
	n, err := dec.arrayBound(o, s)
	if err != nil {
		return err
	}

	if err := dec.checkAllocatable(t.Elem(), int(s)); err != nil {
		return err
	}

	if err := dec.checkUntransmitted(t.Elem(), n, int(s)); err != nil {
		return err
	}

	dec.ensureAlignment(typeAlignment(t.Elem(), tag))

	a := reflect.MakeSlice(t, n, n)
	for i := int(o); i < n; i++ {
		err := dec.fill(a.Index(i), tag, def)
		if err != nil {
			return fmt.Errorf("could not fill index %d of uni-dimensional conformant varying array: %v", i, err)
		}
	}

	v.Set(a)

	return nil
}

// C706 §14.3.3.9 (INFO / FULL): the maximum counts of all dimensions come first, then their pairs of an offset and an
// actual count.
func (dec *Decoder) fillMultiDimensionalConformantVaryingArray(v reflect.Value, t reflect.Type, d int, tag reflect.StructTag, def *[]deferedPtr) error {
	// Read the offset and actual count of each dimensions from the ndr stream.
	m := make([]int, d)
	for i := range m {
		n, err := dec.precedingMax()
		if err != nil {
			return err
		}

		m[i] = int(n)
	}

	o := make([]int, d)
	l := make([]int, d)
	c := make([]int, d)

	for i := range l {
		off, err := dec.readUint32()
		if err != nil {
			return fmt.Errorf("could not read offset of dimension %d: %v", i+1, err)
		}

		s, err := dec.readUint32()
		if err != nil {
			return fmt.Errorf("could not read actual count of dimension %d: %v", i+1, err)
		}

		if err = dec.checkVariance(tags{}, off, s); err != nil {
			return fmt.Errorf("dimension %d: %v", i+1, err)
		}

		c[i] = int(s)
		// As above, elements run from the offset for actual-count entries.
		sum, err := dec.arrayBound(off, s)
		if err != nil {
			return fmt.Errorf("dimension %d: %v", i+1, err)
		}

		// MS-RPCE §3.1.1.5.3.2.1.12 (MUST / FULL): the counts of each dimension are compared.
		if m[i] < sum {
			return fmt.Errorf("dimension %d: max count %d is less than the offset plus actual count %d", i+1, m[i], sum)
		}

		o[i] = int(off)
		l[i] = sum
	}

	if err := dec.checkDimensions(m, dec.objectBufferLen()); err != nil {
		return err
	}

	if err := dec.checkUntransmitted(t, product(m), product(c)); err != nil {
		return err
	}
	// Initialise size of slices
	//   Initialise the size of the 1st dimension
	ty := v.Type()
	v.Set(reflect.MakeSlice(ty, m[0], m[0]))
	// Initialise the size of the other dimensions recursively.
	makeSubSlices(v, m[1:])

	// Get all permutations of the indexes and go through each and fill.
	dec.ensureAlignment(typeAlignment(t, tag))
	// Only the elements from each dimension's offset for its actual count are transmitted.
	return forEachIndex(o, c, func(p []int) error {
		if err := dec.fill(indexValue(v, p), tag, def); err != nil {
			return fmt.Errorf("could not fill index %v of slice: %v", p, err)
		}

		return nil
	})
}
