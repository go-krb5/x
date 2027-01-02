// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package mstypes

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/go-krb5/x/internal/xpress"
	"github.com/go-krb5/x/rpc/ndr"
)

// ClaimsBlob implements https://msdn.microsoft.com/en-us/library/hh554119.aspx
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
type ClaimsSetMetadata struct {
	ClaimsSetSize             uint32
	ClaimsSetBytes            []byte `ndr:"pointer,conformant,size_is:ClaimsSetSize"`
	CompressionFormat         uint16 // Enum see constants for options.
	UncompressedClaimsSetSize uint32
	ReservedType              uint16
	ReservedFieldSize         uint32
	ReservedField             []byte `ndr:"pointer,conformant,size_is:ReservedFieldSize"`
}

// ClaimsSet reads the ClaimsSet type from the NDR encoded ClaimsSetBytes in the ClaimsSetMetadata.
func (m *ClaimsSetMetadata) ClaimsSet() (c ClaimsSet, err error) {
	if len(m.ClaimsSetBytes) < 1 {
		err = errors.New("no bytes available for ClaimsSet")
		return
	}
	// TODO switch statement to decompress ClaimsSetBytes.
	switch m.CompressionFormat {
	case CompressionFormatLZNT1:
		s := hex.EncodeToString(m.ClaimsSetBytes)
		err = fmt.Errorf("ClaimsSet compressed, format LZNT1 not currently supported: %s", s)

		return
	case CompressionFormatXPress:
		s := hex.EncodeToString(m.ClaimsSetBytes)
		err = fmt.Errorf("ClaimsSet compressed, format XPress not currently supported: %s", s)

		return
	case CompressionFormatXPressHuff:
		// The uncompressed size is taken from the PAC and sizes the output buffer, so it is bounded before decompressing.
		if m.UncompressedClaimsSetSize > maxUncompressedClaimsSetSize {
			err = fmt.Errorf("ClaimsSet uncompressed size %d exceeds the maximum of %d", m.UncompressedClaimsSetSize, maxUncompressedClaimsSetSize)
			return
		}

		b, e := xpress.DecompressHuffman(m.ClaimsSetBytes, int(m.UncompressedClaimsSetSize))
		if e != nil {
			err = fmt.Errorf("error decompressing ClaimsSet: %v", e)
			return
		}

		dec := ndr.NewDecoder(bytes.NewReader(b))
		err = dec.Decode(&c)

		return
	}

	dec := ndr.NewDecoder(bytes.NewReader(m.ClaimsSetBytes))
	err = dec.Decode(&c)

	return
}

// ClaimsSet implements https://msdn.microsoft.com/en-us/library/hh554122.aspx
type ClaimsSet struct {
	ClaimsArrayCount  uint32        `ndr:"range:1:4294967295"` // MUST be at least 1.
	ClaimsArrays      []ClaimsArray `ndr:"pointer,conformant,size_is:ClaimsArrayCount"`
	ReservedType      uint16
	ReservedFieldSize uint32
	ReservedField     []byte `ndr:"pointer,conformant,size_is:ReservedFieldSize"`
}

// ClaimsArray implements https://msdn.microsoft.com/en-us/library/hh536458.aspx
type ClaimsArray struct {
	ClaimsSourceType uint16
	ClaimsCount      uint32
	ClaimEntries     []ClaimEntry `ndr:"pointer,conformant,size_is:ClaimsCount"`
}

// ClaimEntry is a NDR union that implements https://msdn.microsoft.com/en-us/library/hh536374.aspx
type ClaimEntry struct {
	ID         string           `ndr:"pointer,conformant,varying,nullterminated"`
	Type       uint16           `ndr:"unionTag"`
	TypeInt64  ClaimTypeInt64   `ndr:"unionField"`
	TypeUInt64 ClaimTypeUInt64  `ndr:"unionField"`
	TypeString ClaimTypeString  `ndr:"unionField"`
	TypeBool   ClaimTypeBoolean `ndr:"unionField"`
}

// SwitchFunc is the ClaimEntry union field selection function.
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
