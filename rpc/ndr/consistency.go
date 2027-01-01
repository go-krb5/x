// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package ndr

import (
	"fmt"
	"math"
	"reflect"
	"strconv"
	"strings"
)

// evaluateCounts replaces size_is and length_is in the tag of field i of a structure with their values.
func evaluateCounts(parent reflect.Value, i int, tag reflect.StructTag) (reflect.StructTag, error) {
	if !strings.Contains(string(tag), "_is:") {
		return tag, nil
	}

	ndrTag := parseTags(tag)

	for attribute, value := range map[string]string{TagSizeIs: sizeValue, TagLengthIs: lengthValue} {
		expr, ok := ndrTag.Map[attribute]
		if !ok {
			continue
		}

		if d, _ := sliceDimensions(parent.Field(i).Type()); d > 1 {
			return tag, fmt.Errorf("%s is not supported for a multi-dimensional array", attribute)
		}

		n, err := evaluate(parent, i, expr)
		if err != nil {
			return tag, fmt.Errorf("invalid %s: %v", attribute, err)
		}

		ndrTag.Map[value] = strconv.FormatUint(n, 10)
	}

	return ndrTag.StructTag(), nil
}

// observedCounts are the counts of an array or string in the stream.
type observedCounts struct {
	null            bool
	maximum, actual *uint32
}

// correlate evaluates size_is and length_is in the tag of field i of a structure. The referent of a count which is a pointer
// follows the structure, so then the counts are kept, and check compares them after the referent was read.
func (dec *Decoder) correlate(parent reflect.Value, i int, tag reflect.StructTag) (evaluated reflect.StructTag, check func() error, err error) {
	if dec.SkipConsistencyChecks {
		return tag, nil, nil
	}

	if !countIsPointer(parent, i, tag) {
		evaluated, err = evaluateCounts(parent, i, tag)

		return evaluated, nil, err
	}

	ndrTag, counts := parseTags(tag), new(observedCounts)

	ndrTag.Map[observedValue] = strconv.Itoa(len(dec.observed))
	dec.observed = append(dec.observed, counts)

	return ndrTag.StructTag(), func() error {
		evaluated, err := evaluateCounts(parent, i, tag)
		if err != nil {
			return err
		}

		return dec.checkObserved(parseTags(evaluated), counts)
	}, nil
}

func countIsPointer(parent reflect.Value, i int, tag reflect.StructTag) bool {
	ndrTag := parseTags(tag)

	for _, attribute := range []string{TagSizeIs, TagLengthIs} {
		name, _, _ := strings.Cut(ndrTag.Map[attribute], "/")

		field, ok := parent.Type().FieldByName(name)
		if !ok || len(field.Index) != 1 || field.Index[0] >= i {
			continue
		}

		if count := parseTags(field.Tag); count.HasValue(TagPointer) {
			return true
		}
	}

	return false
}

func (dec *Decoder) observe(ndrTag tags) *observedCounts {
	i, err := strconv.Atoi(ndrTag.Map[observedValue])
	if err != nil || i >= len(dec.observed) {
		return new(observedCounts)
	}

	return dec.observed[i]
}

func (dec *Decoder) checkObserved(ndrTag tags, counts *observedCounts) error {
	if counts.null {
		return dec.checkNull(ndrTag)
	}

	if counts.maximum != nil {
		if err := dec.checkSize(ndrTag, *counts.maximum); err != nil {
			return err
		}
	}

	if counts.actual != nil {
		return dec.checkVariance(ndrTag, 0, *counts.actual)
	}

	return nil
}

// MS-RPCE §2.2.4.7 (SHOULD / PARTIAL): an expression is the name of an earlier field, which can be divided by a number.
// There are no other operators or constants, and no first_is, last_is and max_is. The union switch is a Go method,
// which can compute anything.
// MS-RPCE §3.1.1.5.3.1 (SHOULD / FULL): the comparison is with the value of the expression.
func evaluate(parent reflect.Value, i int, expr string) (uint64, error) {
	name, divisor, divided := strings.Cut(expr, "/")

	field, ok := parent.Type().FieldByName(name)
	if !ok || len(field.Index) != 1 || field.Index[0] >= i {
		return 0, fmt.Errorf("%s is not an earlier field of %s", name, parent.Type())
	}

	var n uint64

	switch v := parent.Field(field.Index[0]); v.Kind() {
	case reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		n = v.Uint()
	case reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if v.Int() < 0 {
			return 0, fmt.Errorf("%s is negative", name)
		}

		n = uint64(v.Int()) //nolint:gosec // The value is known to be in range or is truncated on purpose.
	default:
		return 0, fmt.Errorf("%s is not an integer", name)
	}

	if divided {
		d, err := strconv.ParseUint(divisor, 10, 32)
		if err != nil || d == 0 {
			return 0, fmt.Errorf("%q is not a divisor", divisor)
		}

		n /= d
	}

	return n, nil
}

// count returns the value of an evaluated size_is or length_is, if the tag has one.
func (t *tags) count(value string) (n uint64, ok bool) {
	s, ok := t.Map[value]
	if !ok {
		return 0, false
	}

	n, err := strconv.ParseUint(s, 10, 64)

	return n, err == nil
}

// maximumCount returns the value of an evaluated size_is as a maximum count, if the tag has one. It is an unsigned long
// in C706 14.3.3.2, 14.3.3.4 and 14.3.4.2, so a larger value would be written as another count.
func (t *tags) maximumCount() (n uint32, ok bool, err error) {
	size, ok := t.count(sizeValue)
	if !ok {
		return 0, false, nil
	}

	if size > math.MaxUint32 {
		return 0, false, fmt.Errorf("%s gives a maximum count of %d but it can be at most %d", t.Map[TagSizeIs], size, uint32(math.MaxUint32))
	}

	return uint32(size), true, nil
}

// checkSize is the conformance correlation validation of MS-RPCE 3.1.1.5.3.2.1.1.
//
// MS-RPCE §3.1.1.5.3.1 (MUST / FULL): the values have to be equal.
// MS-RPCE §3.1.1.5.3.2.1.1 (SHOULD / FULL): the maximum count has to be what size_is gives.
// MS-RPCE §3.1.1.5.3.2.1.1 (MUST / FULL): the stream is an error otherwise.
// MS-RPCE §3.1.1.5.3.2.1.2 (SHOULD / FULL): this is also the case for an array at the end of a structure.
// MS-RPCE §3.1.1.5.3.2.1.2 (MUST / FULL): the stream is an error otherwise.
// MS-RPCE §3.1.1.5.3.2.1.10 (SHOULD / FULL): this is also the case for a string.
// MS-RPCE §3.1.1.5.3.2.1.10 (MUST / FULL): the stream is an error otherwise.
// ASVS v5.0.0-2.2.3 (L2 / FULL): a count has to be the one that the field for it has.
func (dec *Decoder) checkSize(ndrTag tags, maxCount uint32) error {
	dec.observe(ndrTag).maximum = &maxCount

	if n, ok := ndrTag.count(sizeValue); ok && n != uint64(maxCount) && !dec.SkipConsistencyChecks {
		return Errorf("maximum count %d is not the %d that %s gives", maxCount, n, ndrTag.Map[TagSizeIs])
	}

	return nil
}

// checkVariance is the varying correlation validation of MS-RPCE 3.1.1.5.3.2.1.8, and the offset validation of
// 3.1.1.5.3.2.1.7 as no first_is attribute is supported.
//
// MS-RPCE §3.1.1.5.3.2.1.7 (SHOULD / FULL): an offset that isn't zero is refused.
// MS-RPCE §3.1.1.5.3.2.1.7 (MUST / FULL): the stream is an error then.
// MS-RPCE §3.1.1.5.3.2.1.8 (SHOULD / FULL): the actual count has to be what length_is gives.
// MS-RPCE §3.1.1.5.3.2.1.8 (MUST / FULL): the stream is an error otherwise.
// MS-RPCE §3.1.1.5.3.2.1.9 (SHOULD / FULL): this is also the case for an array at the end of a structure.
// MS-RPCE §3.1.1.5.3.2.1.9 (MUST / FULL): the stream is an error otherwise.
func (dec *Decoder) checkVariance(ndrTag tags, offset, actualCount uint32) error {
	if dec.SkipConsistencyChecks {
		return nil
	}

	if offset != 0 {
		return Errorf("array offset %d is not zero", offset)
	}

	dec.observe(ndrTag).actual = &actualCount

	if n, ok := ndrTag.count(lengthValue); ok && n != uint64(actualCount) {
		return Errorf("actual count %d is not the %d that %s gives", actualCount, n, ndrTag.Map[TagLengthIs])
	}

	return nil
}

// checkNull rejects a NULL pointer to an array whose size is not zero, MS-RPCE 3.1.1.5.3.3.1.2.
//
// MS-RPCE §3.1.1.5.3.3.1.2 (SHOULD / FULL): a NULL pointer is refused if size_is isn't zero.
func (dec *Decoder) checkNull(ndrTag tags) error {
	dec.observe(ndrTag).null = true

	if n, ok := ndrTag.count(sizeValue); ok && n != 0 && !dec.SkipConsistencyChecks {
		return Errorf("pointer is NULL but %s gives a count of %d", ndrTag.Map[TagSizeIs], n)
	}

	return nil
}

// checkRange checks the range attribute of an integer, MS-RPCE 3.1.1.5.3.2.2.4.
//
// MS-RPCE §3.1.1.5.3.2.2.4 (SHOULD / PARTIAL): an integer outside of its range is refused. There is no range for the
// number of elements in the chunk of a pipe.
// MS-RPCE §3.1.1.5.3.3.1.3 (SHOULD / PARTIAL): a range on the field that size_is names limits the maximum count. There
// is none for a string without such a field.
// ASVS v5.0.0-2.2.1 (L1 / FULL): a field with a range only has values within it.
func checkRange(v reflect.Value, tag reflect.StructTag) error {
	if !strings.Contains(string(tag), TagRange+":") {
		return nil
	}

	expr := parseTags(tag).Map[TagRange]
	low, high, _ := strings.Cut(expr, ":")

	l, err := strconv.ParseInt(low, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid range %q", expr)
	}

	h, err := strconv.ParseInt(high, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid range %q", expr)
	}

	within := false

	switch v.Kind() {
	case reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		within = h >= 0 && v.Uint() <= uint64(h) && (l < 0 || v.Uint() >= uint64(l))
	case reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		within = v.Int() >= l && v.Int() <= h
	default:
		return fmt.Errorf("the range tag requires an integer field but %s is a %s", v.Type(), v.Kind())
	}

	if !within {
		return Errorf("value %v is not in the range %d to %d", v, l, h)
	}

	return nil
}

// checkCounts checks that the fields which dictate the counts of an array or string of n elements agree with it, as the
// encoding would otherwise be one that a peer has to reject.
//
// MS-RPCE §3.1.1.5.3.2.2.3 (MUST / FULL): counts that don't match the elements aren't written, so the stream has all
// the data that it announces.
// MS-DTYP §2.3.10 (MUST / PARTIAL): a MaximumLength below the Length is refused, but both are rounded down to code units
// first. A Length of 3 with a MaximumLength of 2 is accepted.
func checkCounts(ndrTag tags, n int, varying bool) error {
	if size, ok := ndrTag.count(sizeValue); ok {
		if size < uint64(n) || !varying && size != uint64(n) { //nolint:gosec // The value is known to be in range or is truncated on purpose.
			return fmt.Errorf("%s gives a maximum count of %d but there are %d elements", ndrTag.Map[TagSizeIs], size, n)
		}
	}

	if length, ok := ndrTag.count(lengthValue); ok && length != uint64(n) { //nolint:gosec // The value is known to be in range or is truncated on purpose.
		return fmt.Errorf("%s gives an actual count of %d but there are %d elements", ndrTag.Map[TagLengthIs], length, n)
	}

	return nil
}
