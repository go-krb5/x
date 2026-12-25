// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package mstypes

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"strings"
)

// RPCSID implements https://msdn.microsoft.com/en-us/library/cc230364.aspx
type RPCSID struct {
	Revision            uint8    `ndr:"range:1:1"`  // An 8-bit unsigned integer that specifies the revision level of the SID. This value MUST be set to 0x01.
	SubAuthorityCount   uint8    `ndr:"range:0:15"` // An 8-bit unsigned integer that specifies the number of elements in the SubAuthority array. The maximum number of elements allowed is 15.
	IdentifierAuthority [6]byte  // An RPC_SID_IDENTIFIER_AUTHORITY structure that indicates the authority under which the SID was created. It describes the entity that created the SID. The Identifier Authority value {0,0,0,0,0,5} denotes SIDs created by the NT SID authority.
	SubAuthority        []uint32 `ndr:"conformant,size_is:SubAuthorityCount"` // A variable length array of unsigned 32-bit integers that uniquely identifies a principal relative to the IdentifierAuthority. Its length is determined by SubAuthorityCount.
}

// String returns the string representation of the RPC_SID.
func (s *RPCSID) String() string {
	var strb strings.Builder
	strb.WriteString("S-1-")

	b := append(make([]byte, 2), s.IdentifierAuthority[:]...)
	// For a strange reason this is read big endian: https://msdn.microsoft.com/en-us/library/dd302645.aspx
	i := binary.BigEndian.Uint64(b)
	if i > math.MaxUint32 {
		fmt.Fprintf(&strb, "0x%s", hex.EncodeToString(s.IdentifierAuthority[:]))
	} else {
		fmt.Fprintf(&strb, "%d", i)
	}

	for _, sub := range s.SubAuthority {
		fmt.Fprintf(&strb, "-%d", sub)
	}

	return strb.String()
}

// IsNull returns whether this is the zero value, which no SID has as the revision is always 1. It stands for a NULL
// pointer, such as the one that MS-PAC 2.5 requires for an unused ResourceGroupDomainSid.
func (s RPCSID) IsNull() bool {
	return s.Revision == 0 && s.SubAuthorityCount == 0 && s.IdentifierAuthority == [6]byte{} && len(s.SubAuthority) == 0
}
