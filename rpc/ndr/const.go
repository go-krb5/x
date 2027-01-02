// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package ndr

import "reflect"

// Struct tag values.
const (
	TagConformant = "conformant"
	TagVarying    = "varying"
	TagPointer    = "pointer"
	TagPipe       = "pipe"
	// TagNullTerminated marks a string whose wire representation carries a
	// trailing NUL code unit. The decoder strips a trailing NUL with or without
	// it, except from a string with a length_is that doesn't have this tag, as
	// that gives the length without a terminator. SkipConsistencyChecks of the
	// Decoder strips that one too. Without this tag a string is encoded as
	// exactly its UTF-16 code units, which is the form used by the
	// RPC_UNICODE_STRING buffers in an MS-PAC.
	TagNullTerminated = "nullterminated"
	// TagEnum marks a field that NDR represents as an enumerated type, which
	// C706 14.2.5.1 defines as a signed short integer of 2 octets. Go models
	// enums as named integer types that are commonly wider, so the wire width
	// comes from this tag rather than from the Go type. MIDL's [v1_enum], which
	// is 4 octets, is an untagged 32-bit field.
	//
	// C706 §14.2.5.1 (INFO / FULL): an enumerated type has two octets.
	TagEnum = "enum"
)

// Struct tags that declare the IDL attributes which relate the fields of a structure.
const (
	// TagSizeIs names the earlier field that dictates the maximum count of a conformant array or string, such as
	// size_is:GroupCount. The value may be divided, as in size_is:MaximumLength/2. Only arrays of one dimension are
	// supported.
	TagSizeIs = "size_is"
	// TagLengthIs names the earlier field that dictates the actual count of a varying array or string, in the same form.
	TagLengthIs = "length_is"
	// TagRange limits an integer to an inclusive range, such as range:1:10. MS-RPCE 2.2.4.14.
	TagRange = "range"
)

// The values of size_is and length_is once they are evaluated. If the field that gives them is a pointer whose referent was
// not read yet, observedValue is the index of the counts to compare with them later.
const (
	sizeValue     = "X-size"
	lengthValue   = "X-length"
	observedValue = "X-observed"
)

const (
	topLevelReferent  uint32 = 0x00020000
	referentIncrement uint32 = 4
)

const (
	protocolVersion   uint8  = 1
	commonHeaderBytes uint16 = 8
	bigEndian                = 0
	littleEndian             = 1
	ascii             uint8  = 0
	ebcdic            uint8  = 1
	ieee              uint8  = 0
	vax               uint8  = 1
	cray              uint8  = 2
	ibm               uint8  = 3
)

const defaultMaxObjectBuffer = 16 << 20 // 16MB.

// maxReferentDepth bounds the recursion for a type that contains pointers to itself, whose depth the stream decides.
const maxReferentDepth = 1000

// Byte sizes of primitive types.
const (
	SizeBool   = 1
	SizeChar   = 1
	SizeUint8  = 1
	SizeUint16 = 2
	SizeUint32 = 4
	SizeUint64 = 8
	SizeEnum   = 2
	SizeSingle = 4
	SizeDouble = 8
	SizePtr    = 4
)

const (
	sizeMethod = "Size"
)

const (
	subStringArrayTag               = `ndr:"varying,X-subStringArray"`
	subStringArrayTagNullTerminated = `ndr:"varying,X-subStringArray,nullterminated"`
	subStringArrayValue             = "X-subStringArray"
	// stringMaxValue marks a string whose maximum count directly precedes it, rather than being hoisted.
	stringMaxValue = "X-stringMax"
)

var nullableType = reflect.TypeFor[Nullable]()

const ndrNameSpace = "ndr"

// Union related constants such as struct tag values.
const (
	unionSelectionFuncName = "SwitchFunc"
	TagEncapsulated        = "encapsulated"
	TagUnionTag            = "unionTag"
	TagUnionField          = "unionField"
)
