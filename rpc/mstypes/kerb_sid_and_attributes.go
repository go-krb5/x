// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package mstypes

// KerbSidAndAttributes implements https://msdn.microsoft.com/en-us/library/cc237947.aspx
//
// MS-PAC §2.2.1 (INFO / FULL): the SID and the attributes are there.
// MS-PAC §2.2.1 (MUST / PARTIAL): bits of the attributes which aren't defined are kept. Only compare the ones with a
// constant.
type KerbSidAndAttributes struct {
	SID        RPCSID `ndr:"pointer"` // A pointer to an RPC_SID structure.
	Attributes uint32
}

// SetFlag sets a flag in a uint32 attribute value.
func SetFlag(a *uint32, i uint) {
	*a |= 1 << (31 - i)
}
