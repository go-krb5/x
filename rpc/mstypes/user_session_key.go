// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package mstypes

// CypherBlock implements https://msdn.microsoft.com/en-us/library/cc237040.aspx
type CypherBlock struct {
	Data [8]byte // size = 8.
}

// UserSessionKey implements https://msdn.microsoft.com/en-us/library/cc237080.aspx
//
// MS-PAC §2.5 (INFO / FULL): the key has two blocks of 8 octets. The rest of the structure is in the module
// go-krb5/krb5.
type UserSessionKey struct {
	CypherBlock [2]CypherBlock // size = 2.
}
