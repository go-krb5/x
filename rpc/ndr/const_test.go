// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package ndr

const bodyStart = 20

const TestHeader = "01100800cccccccca00400000000000000000200"

const allocationBudget = 1 << 20

const testPipe = "04000000010000000200000003000000040000000300000001000000020000000300000000000000"

const (
	TestStr         = "hello world!"
	TestStrUTF16Hex = "680065006c006c006f00200077006f0072006c00640021000000"
)

const (
	testUnionSelected1Enc    = "0100000001"
	testUnionSelected2Enc    = "020000000200"
	testUnionSelected1NonEnc = "010000000100000001"
	testUnionSelected2NonEnc = "02000000020000000200"
)
