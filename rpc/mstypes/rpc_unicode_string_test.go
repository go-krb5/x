// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package mstypes

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/go-krb5/x/rpc/ndr"
)

func Test_RPCUnicodeString(t *testing.T) {
	a := new(TestRPCUnicodeString)
	hexStr := TestNDRHeader + TestRPCUnicodeStringBytes
	b, _ := hex.DecodeString(hexStr)
	dec := ndr.NewDecoder(bytes.NewReader(b))

	err := dec.Decode(a)
	if err != nil {
		t.Fatal(err)
	}

	assert.Equal(t, TestRPCUnicodeStringValue, a.RPCStr.Value, "String value not as expected")
}

type TestRPCUnicodeString struct {
	RPCStr     RPCUnicodeString
	OtherValue uint32
}
