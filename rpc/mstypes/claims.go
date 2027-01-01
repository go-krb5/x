// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package mstypes

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/go-krb5/x/internal/xpress"
	"github.com/go-krb5/x/rpc/ndr"
)

// ClaimsBlob implements https://msdn.microsoft.com/en-us/library/hh554119.aspx
//
// MS-ADTS §2.2.18.9 (INFO / FULL): the blob has its size and as many octets.
type ClaimsBlob struct {
	Size        uint32
	EncodedBlob EncodedBlob
}

// EncodedBlob are the bytes of the encoded Claims.
type EncodedBlob []byte

// Size returns the size of the bytes of the encoded Claims. It returns -1, which the NDR codec rejects as a size, when
// the EncodedBlob is not within a ClaimsBlob.
func (b EncodedBlob) Size(c interface{}) int {
	switch cb := c.(type) {
	case ClaimsBlob:
		return int(cb.Size)
	case *ClaimsBlob:
		return int(cb.Size)
	default:
		return -1
	}
}

// ClaimsSetMetadata implements https://msdn.microsoft.com/en-us/library/hh554073.aspx
//
// MS-ADTS §2.2.18.8 (INFO / FULL): all fields are there, and the sizes have to agree with the arrays.
// MS-ADTS §2.2.18.8 (MUST / PARTIAL): ReservedType is ignored when reading. When writing it is what the caller sets,
// and other values than 0 aren't refused.
type ClaimsSetMetadata struct {
	ClaimsSetSize             uint32
	ClaimsSetBytes            []byte `ndr:"pointer,conformant,size_is:ClaimsSetSize"`
	CompressionFormat         uint16 // Enum see constants for options.
	UncompressedClaimsSetSize uint32
	ReservedType              uint16
	ReservedFieldSize         uint32
	ReservedField             []byte `ndr:"pointer,conformant,size_is:ReservedFieldSize"`
}

// ClaimsSetOption changes how a ClaimsSet is read.
type ClaimsSetOption func(o *claimsSetOptions)

type claimsSetOptions struct {
	skipConsistencyChecks bool
}

// WithClaimsSetSkipConsistencyChecks accepts a claims set that contradicts itself or its metadata. By default it is an
// error when the size of the claims set is not UncompressedClaimsSetSize, as in MS-ADTS 3.1.1.11.2.10, when an array has
// no elements although MS-ADTS 2.2.18.5 and 2.2.18.7 require one, or when a count differs from its array, as in MS-RPCE
// 3.1.1.5.3.
//
// Warning: with this the counts of the result are not reliable, so use the length of the slices. See
// [ndr.Decoder.SkipConsistencyChecks]. A compressed claims set still needs the right size.
func WithClaimsSetSkipConsistencyChecks(value bool) ClaimsSetOption {
	return func(o *claimsSetOptions) {
		o.skipConsistencyChecks = value
	}
}

// ClaimsSet reads the ClaimsSet type from the NDR encoded ClaimsSetBytes in the ClaimsSetMetadata, which are
// decompressed first if necessary. The result is empty if there is an error.
//
// MS-ADTS §3.1.1.11.2.10 (INFO / FULL): the claims set is decompressed, compared to its size and decoded, and is empty
// after an error.
// MS-PAC §2.11 (INFO / FULL): the claims of the client are read, whether or not they are compressed.
// MS-PAC §2.13 (INFO / FULL): the claims of the device are read in the same way.
// ASVS v5.0.0-16.5.3 (L2 / FULL): a claims set that is damaged is an error, and no claims are returned with it.
// ASVS v5.0.0-2.2.3 (L2 / FULL): the size after decompression has to be the one that the metadata has.
func (m *ClaimsSetMetadata) ClaimsSet(opts ...ClaimsSetOption) (c ClaimsSet, err error) {
	var o claimsSetOptions
	for _, opt := range opts {
		opt(&o)
	}

	if len(m.ClaimsSetBytes) < 1 {
		return c, errors.New("no bytes available for ClaimsSet")
	}

	b, err := m.decompress()
	if err != nil {
		return c, fmt.Errorf("error decompressing ClaimsSet: %w", err)
	}

	if uint64(len(b)) != uint64(m.UncompressedClaimsSetSize) && !o.skipConsistencyChecks {
		return c, fmt.Errorf("ClaimsSet size %d is not the declared uncompressed size %d", len(b), m.UncompressedClaimsSetSize)
	}

	dec := ndr.NewDecoder(bytes.NewReader(b))
	dec.SkipConsistencyChecks = o.skipConsistencyChecks

	if err = dec.Decode(&c); err != nil {
		return ClaimsSet{}, err
	}

	return c, nil
}

// MS-ADTS §2.2.18.4 (INFO / FULL): all formats are supported, and others are an error.
func (m *ClaimsSetMetadata) decompress() ([]byte, error) {
	var decompress func(in []byte, size int) ([]byte, error)

	switch m.CompressionFormat {
	case CompressionFormatNone:
		return m.ClaimsSetBytes, nil
	case CompressionFormatLZNT1:
		decompress = xpress.DecompressLZNT1
	case CompressionFormatXPress:
		decompress = xpress.DecompressLZ77
	case CompressionFormatXPressHuff:
		decompress = xpress.DecompressHuffman
	default:
		return nil, fmt.Errorf("unknown compression format %d", m.CompressionFormat)
	}

	// The uncompressed size is taken from the PAC and sizes the output buffer, so it is bounded before decompressing.
	// ASVS v5.0.0-5.2.3 (L2 / FULL): the size is limited to 16 MiB before anything is decompressed.
	// ASVS v5.0.0-15.2.2 (L2 / FULL): the size is limited to 16 MiB before anything is decompressed.
	if m.UncompressedClaimsSetSize > maxUncompressedClaimsSetSize {
		return nil, fmt.Errorf("uncompressed size %d exceeds the maximum of %d", m.UncompressedClaimsSetSize, maxUncompressedClaimsSetSize)
	}

	return decompress(m.ClaimsSetBytes, int(m.UncompressedClaimsSetSize))
}

// ClaimsSet implements https://msdn.microsoft.com/en-us/library/hh554122.aspx
//
// MS-ADTS §2.2.18.7 (INFO / FULL): all fields are there, and the counts have to agree with the arrays.
type ClaimsSet struct {
	// MS-ADTS §2.2.18.7 (MUST / FULL): a count of 0 is refused when reading and writing.
	ClaimsArrayCount  uint32        `ndr:"range:1:4294967295"` // MUST be at least 1.
	ClaimsArrays      []ClaimsArray `ndr:"pointer,conformant,size_is:ClaimsArrayCount"`
	ReservedType      uint16
	ReservedFieldSize uint32
	ReservedField     []byte `ndr:"pointer,conformant,size_is:ReservedFieldSize"`
}

// ClaimsArray implements https://msdn.microsoft.com/en-us/library/hh536458.aspx
//
// MS-ADTS §2.2.18.6 (INFO / FULL): the source and the claims are there, and the count has to agree with the array.
// MS-ADTS §2.2.18.3 (INFO / PARTIAL): a source other than Active Directory and certificates isn't refused. Compare it
// to the constants.
type ClaimsArray struct {
	ClaimsSourceType uint16
	ClaimsCount      uint32
	ClaimEntries     []ClaimEntry `ndr:"pointer,conformant,size_is:ClaimsCount"`
}

// ClaimEntry is a NDR union that implements https://msdn.microsoft.com/en-us/library/hh536374.aspx
//
// MS-ADTS §2.2.18.1 (INFO / FULL): the identifier is a string that ends with NUL.
// MS-ADTS §2.2.18.5 (INFO / FULL): the type selects the values, which have at least one and at most 10485760 elements.
type ClaimEntry struct {
	ID         string           `ndr:"pointer,conformant,varying,nullterminated"`
	Type       uint16           `ndr:"unionTag"`
	TypeInt64  ClaimTypeInt64   `ndr:"unionField"`
	TypeUInt64 ClaimTypeUInt64  `ndr:"unionField"`
	TypeString ClaimTypeString  `ndr:"unionField"`
	TypeBool   ClaimTypeBoolean `ndr:"unionField"`
}

// SwitchFunc is the ClaimEntry union field selection function.
//
// MS-ADTS §2.2.18.2 (INFO / PARTIAL): all four types are supported. A claim of another type isn't refused, and has no
// values.
func (u ClaimEntry) SwitchFunc(_ interface{}) string {
	switch u.Type {
	case ClaimTypeIDInt64:
		return "TypeInt64"
	case ClaimTypeIDUInt64:
		return "TypeUInt64"
	case ClaimTypeIDString:
		return "TypeString"
	case ClaimsTypeIDBoolean:
		return "TypeBool"
	}

	return ""
}

// ClaimTypeInt64 is a claim of type int64.
type ClaimTypeInt64 struct {
	ValueCount uint32  `ndr:"range:1:10485760"`
	Value      []int64 `ndr:"pointer,conformant,size_is:ValueCount"`
}

// ClaimTypeUInt64 is a claim of type uint64.
type ClaimTypeUInt64 struct {
	ValueCount uint32   `ndr:"range:1:10485760"`
	Value      []uint64 `ndr:"pointer,conformant,size_is:ValueCount"`
}

// ClaimTypeString is a claim of type string.
type ClaimTypeString struct {
	ValueCount uint32   `ndr:"range:1:10485760"`
	Value      []LPWSTR `ndr:"pointer,conformant,size_is:ValueCount"`
}

// ClaimTypeBoolean is a claim of type bool. MS-ADTS 2.2.18.5 transmits each value as a ULONG64 that is 1 for TRUE
// and 0 for FALSE.
type ClaimTypeBoolean struct {
	ValueCount uint32   `ndr:"range:1:10485760"`
	Value      []uint64 `ndr:"pointer,conformant,size_is:ValueCount"`
}

// Bools returns the values of the claim, where any non-zero value is TRUE.
func (c ClaimTypeBoolean) Bools() []bool {
	b := make([]bool, len(c.Value))
	for i, v := range c.Value {
		b[i] = v != 0
	}

	return b
}
