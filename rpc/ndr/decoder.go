// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package ndr

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"reflect"
	"strings"
)

// Decoder unmarshals NDR byte stream data into a Go struct representation.
//
// ASVS v5.0.0-15.4.1 (L3 / SCOPE): there is no lock, so use each Decoder in one goroutine at a time.
type Decoder struct {
	// MaxObjectBufferLength bounds how many octets Decode will read for one
	// top-level type. The object buffer length is declared by the stream, so
	// honouring it verbatim would let a hostile peer dictate an arbitrarily
	// large read. Zero selects defaultMaxObjectBuffer.
	MaxObjectBufferLength int

	// SkipConsistencyChecks accepts a stream that contradicts itself. By default such a stream is rejected, as the strict
	// data consistency checks of MS-RPCE 3.1.1.5.3 recommend:
	//
	//   - a maximum or actual count that is not what size_is or length_is gives, 3.1.1.5.3.2.1.1 and 3.1.1.5.3.2.1.8
	//   - an array with an offset, which first_is would have to give, 3.1.1.5.3.2.1.7
	//   - a union whose discriminant is not the field that selects it, 3.1.1.5.3.2.1.11
	//   - an integer that is not in its range, 3.1.1.5.3.2.2.4
	//   - a NULL pointer to an array whose size is not zero, 3.1.1.5.3.3.1.2
	//
	// Warning: the length of a slice may then differ from the field that is its count. Use len and not that field, as
	// the stream may come from an attacker. Arrays with an offset have elements before it that were not sent.
	//
	// MS-RPCE §3.1.1.5.3 (SHOULD / FULL): streams that contradict themselves are refused unless this is set.
	// MS-RPCE §3.1.1.5.3.2 (SHOULD / FULL): the checks of target level 5.0 are on by default, as are those of level
	// 6.0.
	SkipConsistencyChecks bool

	// CommonStringLength decodes conformant arrays of strings in the form of C706 14.3.5, in which one maximum count
	// that all strings share precedes the array. MS-RPCE 2.2.4.4 overrides that: each string has its own maximum count,
	// which is what is used by default.
	//
	// Warning: the two forms cannot be told apart by looking at the stream, so this must match the peer.
	//
	// C706 §14.3.5 (INFO / PARTIAL): the form with one maximum count for all strings has to be selected with this, as
	// MS-RPCE replaces it.
	CommonStringLength bool

	src           *bufio.Reader       // the octet stream.
	r             *bufio.Reader       // current source: the stream for headers, the object buffer for a body.
	common        bool                // whether the stream's common header has been read.
	pos           int                 // octets consumed; NDR alignment is relative to this index.
	limit         int                 // stream index one past the end of the object buffer.
	objLen        int                 // size of the object buffer.
	ch            CommonHeader        // NDR common header.
	ph            PrivateHeader       // NDR private header.
	conformantMax []uint32            // conformant max values that were moved to the beginning of the structure.
	s             any                 // pointer to the structure being populated.
	current       []string            // keeps track of the current field being populated.
	observed      []*observedCounts   // counts to compare with a field that is a pointer once its referent is read.
	referents     map[uint32]struct{} // referent ids of the embedded pointers of the current top-level type.
	depth         int                 // number of referents that contain the one being populated.
}

type deferedPtr struct {
	v   reflect.Value
	tag reflect.StructTag
	// check is set for a check that has to follow the referents before it, instead of for a referent.
	check func() error
}

// NewDecoder creates a new instance of a NDR Decoder.
func NewDecoder(r io.Reader) *Decoder {
	dec := new(Decoder)
	dec.src = bufio.NewReader(r)
	dec.r = dec.src

	return dec
}

func (dec *Decoder) discard(n int) error {
	m, err := dec.r.Discard(n)
	dec.pos += m

	if err != nil {
		return fmt.Errorf("error discarding %d bytes from stream: %v", n, err)
	}

	return nil
}

// Decode unmarshals the NDR encoded bytes into the pointer of a struct provided.
//
// A Decoder reads one serialization stream. MS-RPCE 2.2.6 allows a stream to
// carry several top-level types, so successive calls to Decode read successive
// types: the first reads the stream's common header, and each call reads the
// private header of the type that follows.
//
// MS-RPCE §2.2.6 (MUST / FULL): each top-level type is read as a whole, with the byte order of the common header.
// ASVS v5.0.0-1.5.2 (L2 / FULL): only the type that the caller gives is decoded, and every count is checked before
// memory is allocated for it.
// ASVS v5.0.0-16.5.3 (L2 / PARTIAL): damaged data is an error, but what was read before it stays in the value. Don't
// use the value after an error.
func (dec *Decoder) Decode(s any) error {
	dec.s = s
	if v := getReflectValue(s); v.IsValid() {
		if err := checkPipeUsage(v.Type(), reflect.StructTag("")); err != nil {
			return Errorf("%v", err)
		}
	}

	// Headers come from the octet stream itself, not from the previous type's
	// object buffer. Nothing left over from a previous type, including one that
	// failed to decode, carries into this one.
	dec.r = dec.src
	dec.conformantMax = nil
	dec.current = nil
	dec.observed = nil
	dec.referents = map[uint32]struct{}{}

	dec.depth = 0
	if !dec.common {
		if err := dec.readCommonHeader(); err != nil {
			return err
		}

		dec.common = true
	} else {
		// Step over any padding of the preceding object buffer that its type
		// did not consume; the stream is already positioned past it.
		dec.pos = dec.limit
	}

	// The private header MUST be aligned on an 8-byte boundary.
	// MS-RPCE §2.2.6.2 (MUST / FULL): the header of each type starts at a multiple of 8.
	dec.ensureAlignment(8)

	if v := getReflectValue(s); isPrimitive(v) {
		return dec.decodePrimitive(v)
	}

	err := dec.readPrivateHeader()
	if err != nil {
		return err
	}

	// ASVS v5.0.0-5.2.1 (L1 / FULL): a type that is larger than the maximum is refused before it is read.
	if max := dec.maxObjectBuffer(); int64(dec.ph.ObjectBufferLength) > int64(max) {
		return Errorf("object buffer length %d exceeds the maximum of %d octets; raise"+
			" Decoder.MaxObjectBufferLength if a buffer this large is expected", dec.ph.ObjectBufferLength, max)
	}

	// Read the object buffer. Its declared length bounds the read and io.ReadAll
	// grows with the data actually present, so a stream declaring a length far
	// larger than it carries cannot force a large allocation. A short stream is
	// not an error here: the octets actually read are what bound decoding, and a
	// truncated body surfaces as a read error where it runs out. Reading no more
	// than the declared length leaves anything beyond the object buffer in the
	// reader.
	body, err := io.ReadAll(io.LimitReader(dec.src, int64(dec.ph.ObjectBufferLength)))
	if err != nil {
		return Errorf("could not read object buffer: %v", err)
	}

	dec.setObjectBuffer(body)

	// The next 4 bytes are the referent id of the unique pointer to the top-level type. A NULL pointer has no
	// referent, so there is no type to decode into s.
	// C706 §14.3.11.1 (INFO / PARTIAL): the top-level type is a pointer with a referent identifier. NULL is an error,
	// as there is nothing to decode.
	// C706 §14.3.11.2 (INFO / NONE): a top-level reference pointer, which has no identifier, isn't supported.
	ref, err := dec.readUint32()
	if err != nil {
		return Errorf("unable to process byte stream: %v", err)
	}

	if ref == 0 {
		return Errorf("the top-level type is a NULL pointer and has no referent to decode")
	}

	return dec.process(s, reflect.StructTag(""))
}

func (dec *Decoder) setObjectBuffer(body []byte) {
	dec.r = bufio.NewReader(bytes.NewReader(body))
	dec.limit = dec.pos + len(body)
	dec.objLen = len(body)
}

// decodePrimitive reads a top-level primitive type, which has no private header and is padded to 8 octets. MS-RPCE
// 2.2.6.3.
//
// MS-RPCE §2.2.6.3 (MUST / FULL): there is no private header, and the padding to 8 octets is skipped.
func (dec *Decoder) decodePrimitive(v reflect.Value) error {
	body, err := io.ReadAll(io.LimitReader(dec.src, 8))
	if err != nil {
		return Errorf("could not read primitive type: %v", err)
	}

	dec.setObjectBuffer(body)

	if err = dec.fill(v, "", &[]deferedPtr{}); err != nil {
		return Errorf("could not decode: %v", err)
	}

	return nil
}

func (dec *Decoder) process(s any, tag reflect.StructTag) error {
	dec.depth++
	defer func() { dec.depth-- }()

	// ASVS v5.0.0-15.2.2 (L2 / FULL): a type that contains pointers to itself can't be nested without a limit.
	if dec.depth > maxReferentDepth {
		return Errorf("more than %d pointers are nested", maxReferentDepth)
	}
	// The conformant max counts hoisted to the beginning of a structure come
	// first, each aligned as an unsigned long, and the structure's own alignment
	// gap follows them. MIDL generated stubs marshal the conformance before
	// aligning the structure, so this is the layout Windows emits. Align here
	// and fill the fields directly below so that fill does not align again.
	// http://pubs.opengroup.org/onlinepubs/9629399/chap14.htm#tagfcjh_37
	v := getReflectValue(s)
	if v.Kind() == reflect.Pointer {
		// C706 14.3.10: referents aren't shared, so what the pointer may already point to isn't used.
		v.Set(reflect.New(v.Type().Elem()))

		v = v.Elem()
		s = v
	}

	structure := v.Kind() == reflect.Struct

	err := dec.scanConformantArrays(s, tag)
	if err != nil {
		return err
	}

	if structure {
		dec.ensureAlignment(typeAlignment(v.Type(), tag))
	}
	// Recursively fill the struct fields.
	var localDef []deferedPtr
	if structure {
		err = dec.fillStruct(v, &localDef)
	} else {
		err = dec.fill(s, tag, &localDef)
	}

	if err != nil {
		return Errorf("could not decode: %v", err)
	}
	// Read any deferred referents associated with pointers.
	// C706 §14.3.12.3 (INFO / FULL): the referents come after the structure, in the order of their pointers.
	for _, p := range localDef {
		if err = dec.processDeferred(p); err != nil {
			return fmt.Errorf("could not decode deferred referent: %v", err)
		}
	}

	return nil
}

func (dec *Decoder) processDeferred(p deferedPtr) error {
	if p.check != nil {
		return p.check()
	}

	if err := dec.process(p.v, p.tag); err != nil || dec.SkipConsistencyChecks {
		return err
	}

	return checkRange(p.v, p.tag)
}

// C706 §14.3.7.1 (INFO / FULL): the maximum counts are at the start of the outermost structure.
// C706 §14.3.7.2 (INFO / FULL): only the maximum counts are moved there, and the offset and the actual count stay with
// the elements.
func (dec *Decoder) scanConformantArrays(s any, tag reflect.StructTag) error {
	err := dec.conformantScan(s, tag)
	if err != nil {
		return fmt.Errorf("failed to scan for embedded conformant arrays: %v", err)
	}

	for i := range dec.conformantMax {
		dec.conformantMax[i], err = dec.readUint32()
		if err != nil {
			return fmt.Errorf("could not read preceding conformant max count index %d: %v", i, err)
		}
	}

	return nil
}

func (dec *Decoder) conformantScan(s any, tag reflect.StructTag) error {
	ndrTag := parseTags(tag)
	if ndrTag.HasValue(TagPointer) {
		return nil
	}

	v := getReflectValue(s)
	switch v.Kind() {
	case reflect.Struct:
		if err := checkConformantPlacement(v); err != nil {
			return err
		}

		for i := 0; i < v.NumField(); i++ {
			err := dec.conformantScan(v.Field(i), v.Type().Field(i).Tag)
			if err != nil {
				return err
			}
		}
	case reflect.String:
		if !ndrTag.HasValue(TagConformant) {
			break
		}

		dec.conformantMax = append(dec.conformantMax, uint32(0))
	case reflect.Slice:
		if !ndrTag.HasValue(TagConformant) {
			break
		}

		d, t := sliceDimensions(v.Type())
		for i := 0; i < d; i++ {
			dec.conformantMax = append(dec.conformantMax, uint32(0))
		}
		// C706 14.3.5 has a common max for the strings within the array.
		if t.Kind() == reflect.String && dec.CommonStringLength {
			dec.conformantMax = append(dec.conformantMax, uint32(0))
		}
	}

	return nil
}

// C706 §14.3.12.1 (INFO / FULL): a pointer is its referent identifier, and zero is NULL.
// C706 §14.3.12.2 (INFO / NONE): an embedded reference pointer isn't supported. Its value has no meaning, but zero is
// read as NULL here.
func (dec *Decoder) isPointer(v reflect.Value, tag reflect.StructTag, def *[]deferedPtr) (bool, error) {
	// Pointer so defer filling the referent.
	ndrTag := parseTags(tag)
	if ndrTag.HasValue(TagPointer) {
		p, err := dec.readUint32()
		if err != nil {
			return true, fmt.Errorf("could not read pointer: %v", err)
		}

		ndrTag.delete(TagPointer)

		if p != 0 {
			// C706 14.3.10: unique pointers cannot be aliases, so each non-NULL referent id appears once. A repeated
			// id would otherwise read a second referent that the stream does not carry.
			// C706 §14.3.10 (INFO / PARTIAL): unique pointers are supported. The aliases of full pointers are refused.
			if _, ok := dec.referents[p]; ok {
				return true, Errorf("referent id %#x is repeated but unique pointers cannot be aliases", p)
			}

			dec.referents[p] = struct{}{}
			// if pointer is not zero add to the deferred items at end of stream.
			*def = append(*def, deferedPtr{v: v, tag: ndrTag.StructTag()})
		} else {
			if err = dec.checkNull(ndrTag); err != nil {
				return true, err
			}
			// There is no referent, so nothing that the value held before may remain.
			if v.CanSet() {
				v.SetZero()
			}
		}

		return true, nil
	}

	return false, nil
}

func getReflectValue(s any) (v reflect.Value) {
	if r, ok := s.(reflect.Value); ok {
		v = r
	} else if reflect.ValueOf(s).Kind() == reflect.Pointer {
		v = reflect.ValueOf(s).Elem()
	}

	return
}

func (dec *Decoder) fill(s any, tag reflect.StructTag, localDef *[]deferedPtr) error { //nolint:gocyclo // One switch over the kinds of value.
	v := getReflectValue(s)

	//// Pointer so defer filling the referent.
	ptr, err := dec.isPointer(v, tag, localDef)
	if err != nil {
		return fmt.Errorf("could not process struct field(%s): %v", strings.Join(dec.current, "/"), err)
	}

	if ptr {
		return nil
	}

	// An enumerated type is a signed short whatever the width of the Go type.
	if ndrTag := parseTags(tag); ndrTag.HasValue(TagEnum) {
		return dec.fillEnum(v)
	}

	// Populate the value from the byte stream.
	switch v.Kind() {
	case reflect.Struct:
		// A structure is aligned in the octet stream to the largest of the
		// alignments of the fields it contains. C706 14.3.2.
		dec.ensureAlignment(typeAlignment(v.Type(), tag))
		return dec.fillStruct(v, localDef)
	case reflect.Bool:
		i, err := dec.readBool()
		if err != nil {
			return fmt.Errorf("could not fill %s: %v", v.Type().Name(), err)
		}

		v.SetBool(i)
	case reflect.Uint8:
		i, err := dec.readUint8()
		if err != nil {
			return fmt.Errorf("could not fill %s: %v", v.Type().Name(), err)
		}

		v.SetUint(uint64(i))
	case reflect.Uint16:
		i, err := dec.readUint16()
		if err != nil {
			return fmt.Errorf("could not fill %s: %v", v.Type().Name(), err)
		}

		v.SetUint(uint64(i))
	case reflect.Uint32:
		i, err := dec.readUint32()
		if err != nil {
			return fmt.Errorf("could not fill %s: %v", v.Type().Name(), err)
		}

		v.SetUint(uint64(i))
	case reflect.Uint64:
		i, err := dec.readUint64()
		if err != nil {
			return fmt.Errorf("could not fill %s: %v", v.Type().Name(), err)
		}

		v.SetUint(i)
	case reflect.Int8:
		i, err := dec.readInt8()
		if err != nil {
			return fmt.Errorf("could not fill %s: %v", v.Type().Name(), err)
		}

		v.SetInt(int64(i))
	case reflect.Int16:
		i, err := dec.readInt16()
		if err != nil {
			return fmt.Errorf("could not fill %s: %v", v.Type().Name(), err)
		}

		v.SetInt(int64(i))
	case reflect.Int32:
		i, err := dec.readInt32()
		if err != nil {
			return fmt.Errorf("could not fill %s: %v", v.Type().Name(), err)
		}

		v.SetInt(int64(i))
	case reflect.Int64:
		i, err := dec.readInt64()
		if err != nil {
			return fmt.Errorf("could not fill %s: %v", v.Type().Name(), err)
		}

		v.SetInt(i)
	case reflect.String:
		ndrTag := parseTags(tag)
		// strings are always varying so this is assumed without an explicit tag.
		str, err := dec.readString(ndrTag)
		if err != nil {
			return fmt.Errorf("could not fill string: %v", err)
		}

		v.SetString(str)
	case reflect.Float32:
		i, err := dec.readFloat32()
		if err != nil {
			return fmt.Errorf("could not fill %v: %v", v.Type().Name(), err)
		}

		v.SetFloat(float64(i))
	case reflect.Float64:
		i, err := dec.readFloat64()
		if err != nil {
			return fmt.Errorf("could not fill %v: %v", v.Type().Name(), err)
		}

		v.SetFloat(float64(i))
	case reflect.Array:
		err := dec.fillFixedArray(v, tag, localDef)
		if err != nil {
			return err
		}
	case reflect.Slice:
		if v.Type().Implements(reflect.TypeOf(new(RawBytes)).Elem()) && v.Type().Elem().Kind() == reflect.Uint8 {
			// field is for rawbytes.
			err := dec.readRawBytes(v, tag)
			if err != nil {
				return fmt.Errorf("could not fill raw bytes struct field(%s): %v", strings.Join(dec.current, "/"), err)
			}

			break
		}

		ndrTag := parseTags(tag)
		conformant := ndrTag.HasValue(TagConformant)

		varying := ndrTag.HasValue(TagVarying)
		if ndrTag.HasValue(TagPipe) {
			err := dec.fillPipe(v, tag)
			if err != nil {
				return err
			}

			break
		}

		_, t := sliceDimensions(v.Type())
		if t.Kind() == reflect.String && !ndrTag.HasValue(subStringArrayValue) {
			// String array.
			err := dec.readStringsArray(v, tag, localDef)
			if err != nil {
				return err
			}

			break
		}
		// varying is assumed as fixed arrays use the Go array type rather than slice.
		switch {
		case conformant && varying:
			err := dec.fillConformantVaryingArray(v, tag, localDef)
			if err != nil {
				return err
			}
		case varying:
			err := dec.fillVaryingArray(v, tag, ndrTag, localDef)
			if err != nil {
				return err
			}
		default:
			// default to conformant and not varying.
			err := dec.fillConformantArray(v, tag, localDef)
			if err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("unsupported type")
	}

	return nil
}

// MS-RPCE §3.1.1.5.3.2.2.3 (SHOULD / FULL): a stream that ends too early is an error.
func (dec *Decoder) readBytes(n int) ([]byte, error) {
	// TODO make this take an int64 as input to allow for larger values on all systems?
	b := make([]byte, n)
	m, err := io.ReadFull(dec.r, b)
	dec.pos += m

	if err != nil {
		return b, fmt.Errorf("error reading bytes from stream: %v", err)
	}

	return b, nil
}

// C706 §14.3.6 (INFO / FULL): the members are read in their order.
func (dec *Decoder) fillStruct(v reflect.Value, localDef *[]deferedPtr) error { //nolint:gocyclo // One switch over the kinds of value.
	var err error

	dec.current = append(dec.current, v.Type().Name()) // Track the current field being filled.
	// in case struct is a union, track this and the selected union field for efficiency.
	var unionTag reflect.Value

	var unionField string // field to fill if struct is a union.

	var unionSelected bool

	var discriminant reflect.Value // the first of the two copies of the discriminant.
	// Go through each field in the struct and recursively fill.
	for i := 0; i < v.NumField(); i++ {
		fieldName := v.Type().Field(i).Name
		dec.current = append(dec.current, fieldName) // Track the current field being filled.
		// fmt.Fprintf(os.Stderr, "DEBUG Decoding: %s\n", strings.Join(dec.current, "/")).
		structTag := v.Type().Field(i).Tag
		ndrTag := parseTags(structTag)

		// Union handling.
		if !unionTag.IsValid() {
			// Is this field a union tag?
			unionTag, discriminant, err = dec.isUnion(v.Field(i), structTag)
			if err != nil {
				return err
			}
		} else {
			// What is the selected field value of the union if we don't already know.
			if !unionSelected {
				unionField, err = unionSelectedField(v, unionTag)
				if err != nil {
					return fmt.Errorf("could not determine selected union value field for %s with discriminant"+
						" tag %v: %v", v.Type().Name(), unionTag, err)
				}

				unionSelected = true
			}

			if ndrTag.HasValue(TagUnionField) && fieldName != unionField {
				// is a union and this field has not been selected so will skip it.
				// Its hoisted conformant max counts were still read from the front of
				// the structure, so discard them to keep the consume order aligned
				// with the scan order.
				// C706 §14.3.8 (INFO / FULL): only the selected member is in the stream.
				for j := 0; j < conformantSlots(v.Field(i), structTag, dec.CommonStringLength); j++ {
					if _, err := dec.precedingMax(); err != nil {
						return err
					}
				}

				dec.current = dec.current[:len(dec.current)-1] // This field has been skipped so remove it from the current field tracker.

				continue
			}
		}

		var check func() error

		if structTag, check, err = dec.correlate(v, i, structTag); err != nil {
			return fmt.Errorf("could not fill struct field(%s): %v", strings.Join(dec.current, "/"), err)
		}

		// Check if field is a pointer.
		if v.Field(i).Type().Implements(reflect.TypeOf(new(RawBytes)).Elem()) &&
			v.Field(i).Type().Kind() == reflect.Slice && v.Field(i).Type().Elem().Kind() == reflect.Uint8 {
			// field is for rawbytes.
			structTag, err = addSizeToTag(v, v.Field(i), structTag)
			if err != nil {
				return fmt.Errorf("could not get rawbytes field(%s) size: %v", strings.Join(dec.current, "/"), err)
			}

			ptr, err := dec.isPointer(v.Field(i), structTag, localDef)
			if err != nil {
				return fmt.Errorf("could not process struct field(%s): %v", strings.Join(dec.current, "/"), err)
			}

			if !ptr {
				err := dec.readRawBytes(v.Field(i), structTag)
				if err != nil {
					return fmt.Errorf("could not fill raw bytes struct field(%s): %v", strings.Join(dec.current, "/"), err)
				}
			}
		} else {
			err := dec.fill(v.Field(i), structTag, localDef)
			if err != nil {
				return fmt.Errorf("could not fill struct field(%s): %v", strings.Join(dec.current, "/"), err)
			}
		}

		if check != nil {
			*localDef = append(*localDef, deferedPtr{check: check})
		}

		if !dec.SkipConsistencyChecks {
			// The referent of a pointer is read and checked later.
			if !ndrTag.HasValue(TagPointer) {
				if err = checkRange(v.Field(i), structTag); err != nil {
					return fmt.Errorf("could not fill struct field(%s): %v", strings.Join(dec.current, "/"), err)
				}
			}

			// MS-RPCE §3.1.1.5.3.2.1.11 (SHOULD / FULL): both copies of the discriminant have to be equal.
			// MS-RPCE §3.1.1.5.3.2.1.11 (MUST / FULL): the stream is an error otherwise.
			if discriminant.IsValid() && !discriminant.Equal(v.Field(i)) {
				return Errorf("union discriminant %v of %s is not the %v that selects it", v.Field(i), v.Type().Name(), discriminant)
			}
		}

		discriminant = reflect.Value{}
		dec.current = dec.current[:len(dec.current)-1] // This field has been filled so remove it from the current field tracker.
	}

	dec.current = dec.current[:len(dec.current)-1] // This field has been filled so remove it from the current field tracker.

	return nil
}
