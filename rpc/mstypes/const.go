// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package mstypes

// Compression format assigned numbers. https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-xca/a8b7cb0a-92a6-4187-a23b-5e14273b96f8
const (
	CompressionFormatNone       uint16 = 0
	CompressionFormatLZNT1      uint16 = 2 // LZNT1 aka ntfs compression.
	CompressionFormatXPress     uint16 = 3 // plain LZ77.
	CompressionFormatXPressHuff uint16 = 4 // LZ77+Huffman - The Huffman variant of the XPRESS compression format uses LZ77-style dictionary compression combined with Huffman coding.
)

const maxUncompressedClaimsSetSize = 16 << 20

// Claims source type assigned numbers. https://msdn.microsoft.com/en-us/library/hh553809.aspx
const (
	ClaimsSourceTypeAD          uint16 = 1
	ClaimsSourceTypeCertificate uint16 = 2
)

// Claim Type assigned numbers.
const (
	ClaimTypeIDInt64    uint16 = 1
	ClaimTypeIDUInt64   uint16 = 2
	ClaimTypeIDString   uint16 = 3
	ClaimsTypeIDBoolean uint16 = 6
)

const (
	unixEpochDiff = 116444736000000000

	unixEpochDiffSeconds = unixEpochDiff / periodsPerSecond

	periodsPerSecond = 10000000
)

// Attributes of a security group membership and can be combined by using the bitwise OR operation.
// They are used by an access check mechanism to specify whether the membership is to be used in an access check decision.
const (
	SEGroupMandatory        = 31
	SEGroupEnabledByDefault = 30
	SEGroupEnabled          = 29
	SEGroupOwner            = 28
	SEGroupResource         = 2
	// All other bits MUST be set to zero and MUST be  ignored on receipt.
)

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
