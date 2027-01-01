// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package mstypes

// LPWSTR implements https://msdn.microsoft.com/en-us/library/cc230355.aspx, a [string] wchar_t pointer whose
// representation includes its terminating NUL.
//
// MS-DTYP §2.2.36 (MUST / FULL): the type is declared with string semantics.
// MS-DTYP §2.2.36 (MAY / FULL): the terminator is written, and strings with and without it are read.
type LPWSTR struct {
	Value string `ndr:"pointer,conformant,varying,nullterminated"`
}

// String returns the string representation of LPWSTR data type.
func (s *LPWSTR) String() string {
	return s.Value
}
