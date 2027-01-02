// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package ndr

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"reflect"
)

// Bool is an NDR Boolean which is a logical quantity that assumes one of two values: TRUE or FALSE.
// NDR represents a Boolean as one octet.
// It represents a value of FALSE as a zero octet, an octet in which every bit is reset.
// It represents a value of TRUE as a non-zero octet, an octet in which one or more bits are set.

// Char is an NDR character.
// NDR represents a character as one octet.
// Characters have two representation formats: ASCII and EBCDIC.

// USmall is an unsigned 8 bit integer.

// UShort is an unsigned 16 bit integer.

// ULong is an unsigned 32 bit integer.

// UHyper is an unsigned 64 bit integer.

// Small is an signed 8 bit integer.

// Short is an signed 16 bit integer.

// Long is an signed 32 bit integer.

// Hyper is an signed 64 bit integer.

// Enum is the NDR representation of enumerated types as signed short integers (2 octets).

// Single is an NDR defined single-precision floating-point data type.

// Double is an NDR defined double-precision floating-point data type.

// C706 §14.2.3 (INFO / FULL): any octet other than zero is TRUE.
func (dec *Decoder) readBool() (bool, error) {
	i, err := dec.readUint8()
	if err != nil {
		return false, err
	}

	if i != 0 {
		return true, nil
	}

	return false, nil
}

func (dec *Decoder) readUint8() (uint8, error) {
	b, err := dec.r.ReadByte()
	if err != nil {
		return uint8(0), err
	}

	dec.pos++

	return b, nil
}

func (dec *Decoder) readUint16() (uint16, error) {
	dec.ensureAlignment(SizeUint16)

	b, err := dec.readBytes(SizeUint16)
	if err != nil {
		return uint16(0), err
	}

	return dec.ch.Endianness.Uint16(b), nil
}

// C706 §14.2.5 (INFO / FULL): integers have 1, 2, 4 or 8 octets in the byte order of the stream.
func (dec *Decoder) readUint32() (uint32, error) {
	dec.ensureAlignment(SizeUint32)

	b, err := dec.readBytes(SizeUint32)
	if err != nil {
		return uint32(0), err
	}

	return dec.ch.Endianness.Uint32(b), nil
}

func (dec *Decoder) readUint64() (uint64, error) {
	dec.ensureAlignment(SizeUint64)

	b, err := dec.readBytes(SizeUint64)
	if err != nil {
		return uint64(0), err
	}

	return dec.ch.Endianness.Uint64(b), nil
}

func (dec *Decoder) readInt8() (int8, error) {
	dec.ensureAlignment(SizeUint8)

	b, err := dec.readBytes(SizeUint8)
	if err != nil {
		return 0, err
	}

	var i int8

	buf := bytes.NewReader(b)

	err = binary.Read(buf, dec.ch.Endianness, &i)
	if err != nil {
		return 0, err
	}

	return i, nil
}

func (dec *Decoder) readInt16() (int16, error) {
	dec.ensureAlignment(SizeUint16)

	b, err := dec.readBytes(SizeUint16)
	if err != nil {
		return 0, err
	}

	var i int16

	buf := bytes.NewReader(b)

	err = binary.Read(buf, dec.ch.Endianness, &i)
	if err != nil {
		return 0, err
	}

	return i, nil
}

func (dec *Decoder) readInt32() (int32, error) {
	dec.ensureAlignment(SizeUint32)

	b, err := dec.readBytes(SizeUint32)
	if err != nil {
		return 0, err
	}

	var i int32

	buf := bytes.NewReader(b)

	err = binary.Read(buf, dec.ch.Endianness, &i)
	if err != nil {
		return 0, err
	}

	return i, nil
}

func (dec *Decoder) readInt64() (int64, error) {
	dec.ensureAlignment(SizeUint64)

	b, err := dec.readBytes(SizeUint64)
	if err != nil {
		return 0, err
	}

	var i int64

	buf := bytes.NewReader(b)

	err = binary.Read(buf, dec.ch.Endianness, &i)
	if err != nil {
		return 0, err
	}

	return i, nil
}

// C706 §14.2.6.1 (INFO / FULL): the format is the one of IEEE with 4 octets.
func (dec *Decoder) readFloat32() (f float32, err error) {
	dec.ensureAlignment(SizeSingle)

	b, err := dec.readBytes(SizeSingle)
	if err != nil {
		return
	}

	bits := dec.ch.Endianness.Uint32(b)
	f = math.Float32frombits(bits)

	return
}

// C706 §14.2.6.1 (INFO / FULL): the format is the one of IEEE with 8 octets.
func (dec *Decoder) readFloat64() (f float64, err error) {
	dec.ensureAlignment(SizeDouble)

	b, err := dec.readBytes(SizeDouble)
	if err != nil {
		return
	}

	bits := dec.ch.Endianness.Uint64(b)
	f = math.Float64frombits(bits)

	return
}

// MS-RPCE §2.2.4.11 (MUST / FULL): a value above 32767 is refused.
func (dec *Decoder) fillEnum(v reflect.Value) error {
	i, err := dec.readInt16()
	if err != nil {
		return fmt.Errorf("could not fill enum %s: %v", v.Type().Name(), err)
	}
	// Windows rejects an enum16 value above 32767 read as unsigned, which is every negative value.
	if i < 0 {
		return fmt.Errorf("enum value %d is negative", i)
	}

	switch v.Kind() {
	case reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		if v.OverflowUint(uint64(i)) {
			return fmt.Errorf("enum value %d overflows %s", i, v.Type())
		}

		v.SetUint(uint64(i))
	case reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if v.OverflowInt(int64(i)) {
			return fmt.Errorf("enum value %d overflows %s", i, v.Type())
		}

		v.SetInt(int64(i))
	default:
		return fmt.Errorf("the enum tag requires an integer field but %s is a %s", v.Type(), v.Kind())
	}

	return nil
}

// MS-RPCE §3.1.1.5.3.2.2.6 (SHOULD / FULL): the octets of a gap can have any value.
func (dec *Decoder) ensureAlignment(n int) {
	if s := dec.pos % n; s != 0 {
		// A failure here surfaces on the read that follows.
		_ = dec.discard(n - s)
	}
}

// isPrimitive returns whether a type is an NDR primitive type, C706 14.2.
func isPrimitive(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Bool, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
		reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Float32, reflect.Float64:
		return true
	}

	return false
}
