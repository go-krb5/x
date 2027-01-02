// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package mstypes

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/rpc/ndr"
)

func Test_ClientClaimsInfoStr_Unmarshal(t *testing.T) {
	b, _ := hex.DecodeString(ClientClaimsInfoStr)
	m := new(ClaimsSetMetadata)
	dec := ndr.NewDecoder(bytes.NewReader(b))

	err := dec.Decode(m)
	if err != nil {
		t.Errorf("error decoding ClaimsSetMetadata %v", err)
	}

	k, err := m.ClaimsSet()
	if err != nil {
		t.Errorf("error retrieving ClaimsSet %v", err)
	}

	assert.Equal(t, uint32(1), k.ClaimsArrayCount, "claims array count not as expected")
	assert.Equal(t, ClaimsSourceTypeAD, k.ClaimsArrays[0].ClaimsSourceType, "claims source type not as expected")
	assert.Equal(t, uint32(1), k.ClaimsArrays[0].ClaimsCount, "claims count not as expected")
	assert.Equal(t, uint16(3), k.ClaimsArrays[0].ClaimEntries[0].Type, "claims entry type not as expected")
	assert.Equal(t, uint32(1), k.ClaimsArrays[0].ClaimEntries[0].TypeString.ValueCount, "claims value count not as expected")
	assert.Equal(t, ClaimsEntryIDStr, k.ClaimsArrays[0].ClaimEntries[0].ID, "claims entry ID not as expected")
	assert.Equal(t, []LPWSTR{{ClaimsEntryValueStr}}, k.ClaimsArrays[0].ClaimEntries[0].TypeString.Value, "claims value not as expected")
	assert.Equal(t, CompressionFormatNone, m.CompressionFormat, "compression format not as expected")
}

func Test_ClientClaimsMultiValueUint_Unmarshal(t *testing.T) {
	b, _ := hex.DecodeString(ClientClaimsInfoMultiUint)
	m := new(ClaimsSetMetadata)
	dec := ndr.NewDecoder(bytes.NewReader(b))

	err := dec.Decode(m)
	if err != nil {
		t.Errorf("error decoding ClaimsSetMetadata %v", err)
	}

	k, err := m.ClaimsSet()
	if err != nil {
		t.Errorf("error retrieving ClaimsSet %v", err)
	}

	assert.Equal(t, uint32(1), k.ClaimsArrayCount, "claims array count not as expected")
	assert.Equal(t, ClaimsSourceTypeAD, k.ClaimsArrays[0].ClaimsSourceType, "claims source type not as expected")
	assert.Equal(t, uint32(1), k.ClaimsArrays[0].ClaimsCount, "claims count not as expected")
	assert.Equal(t, ClaimTypeIDUInt64, k.ClaimsArrays[0].ClaimEntries[0].Type, "claims entry type not as expected")
	assert.Equal(t, uint32(4), k.ClaimsArrays[0].ClaimEntries[0].TypeUInt64.ValueCount, "claims value count not as expected")
	assert.Equal(t, ClaimsEntryIDUInt64, k.ClaimsArrays[0].ClaimEntries[0].ID, "claims entry ID not as expected")
	assert.Equal(t, []uint64{655369, 65543, 65542, 65536}, k.ClaimsArrays[0].ClaimEntries[0].TypeUInt64.Value, "claims value not as expected")
	assert.Equal(t, CompressionFormatNone, m.CompressionFormat, "compression format not as expected")
}

func Test_ClientClaimsInt_Unmarshal(t *testing.T) {
	b, _ := hex.DecodeString(ClientClaimsInfoInt)
	m := new(ClaimsSetMetadata)
	dec := ndr.NewDecoder(bytes.NewReader(b))

	err := dec.Decode(m)
	if err != nil {
		t.Errorf("error decoding ClaimsSetMetadata %v", err)
	}

	k, err := m.ClaimsSet()
	if err != nil {
		t.Errorf("error retrieving ClaimsSet %v", err)
	}

	assert.Equal(t, uint32(1), k.ClaimsArrayCount, "claims array count not as expected")
	assert.Equal(t, ClaimsSourceTypeAD, k.ClaimsArrays[0].ClaimsSourceType, "claims source type not as expected")
	assert.Equal(t, uint32(1), k.ClaimsArrays[0].ClaimsCount, "claims count not as expected")
	assert.Equal(t, ClaimTypeIDInt64, k.ClaimsArrays[0].ClaimEntries[0].Type, "claims entry type not as expected")
	assert.Equal(t, uint32(1), k.ClaimsArrays[0].ClaimEntries[0].TypeInt64.ValueCount, "claims value count not as expected")
	assert.Equal(t, ClaimsEntryIDInt64, k.ClaimsArrays[0].ClaimEntries[0].ID, "claims entry ID not as expected")
	assert.Equal(t, []int64{ClaimsEntryValueInt64}, k.ClaimsArrays[0].ClaimEntries[0].TypeInt64.Value, "claims value not as expected")
	assert.Equal(t, CompressionFormatNone, m.CompressionFormat, "compression format not as expected")
}

func Test_ClientClaimsMultiValueStr_Unmarshal(t *testing.T) {
	b, _ := hex.DecodeString(ClientClaimsInfoMultiStr)
	m := new(ClaimsSetMetadata)
	dec := ndr.NewDecoder(bytes.NewReader(b))

	err := dec.Decode(m)
	if err != nil {
		t.Errorf("error decoding ClaimsSetMetadata %v", err)
	}

	k, err := m.ClaimsSet()
	if err != nil {
		t.Errorf("error retrieving ClaimsSet %v", err)
	}

	assert.Equal(t, uint32(1), k.ClaimsArrayCount, "claims array count not as expected")
	assert.Equal(t, ClaimsSourceTypeAD, k.ClaimsArrays[0].ClaimsSourceType, "claims source type not as expected")
	assert.Equal(t, uint32(1), k.ClaimsArrays[0].ClaimsCount, "claims count not as expected")
	assert.Equal(t, ClaimTypeIDString, k.ClaimsArrays[0].ClaimEntries[0].Type, "claims entry type not as expected")
	assert.Equal(t, uint32(4), k.ClaimsArrays[0].ClaimEntries[0].TypeString.ValueCount, "claims value count not as expected")
	assert.Equal(t, "ad://ext/otherIpPhone:88d5de9f6b4af985", k.ClaimsArrays[0].ClaimEntries[0].ID, "claims entry ID not as expected")
	assert.Equal(t, []LPWSTR{{"str1"}, {"str2"}, {"str3"}, {"str4"}}, k.ClaimsArrays[0].ClaimEntries[0].TypeString.Value, "claims value not as expected")
	assert.Equal(t, CompressionFormatNone, m.CompressionFormat, "compression format not as expected")
}

func Test_ClientClaimsInfoMultiEntry_Unmarshal(t *testing.T) {
	b, _ := hex.DecodeString(ClientClaimsInfoMulti)
	m := new(ClaimsSetMetadata)
	dec := ndr.NewDecoder(bytes.NewReader(b))

	err := dec.Decode(m)
	if err != nil {
		t.Errorf("error decoding ClaimsSetMetadata %v", err)
	}

	k, err := m.ClaimsSet()
	if err != nil {
		t.Errorf("error retrieving ClaimsSet %v", err)
	}

	assert.Equal(t, uint32(1), k.ClaimsArrayCount, "claims array count not as expected")
	assert.Equal(t, ClaimsSourceTypeAD, k.ClaimsArrays[0].ClaimsSourceType, "claims source type not as expected")
	assert.Equal(t, uint32(2), k.ClaimsArrays[0].ClaimsCount, "claims count not as expected")
	assert.Equal(t, uint16(1), k.ClaimsArrays[0].ClaimEntries[0].Type, "claims entry type not as expected")
	assert.Equal(t, uint32(1), k.ClaimsArrays[0].ClaimEntries[0].TypeInt64.ValueCount, "claims value count not as expected")
	assert.Equal(t, ClaimsEntryIDInt64, k.ClaimsArrays[0].ClaimEntries[0].ID, "claims entry ID not as expected")
	assert.Equal(t, []int64{int64(28)}, k.ClaimsArrays[0].ClaimEntries[0].TypeInt64.Value, "claims value not as expected")
	assert.Equal(t, uint16(3), k.ClaimsArrays[0].ClaimEntries[1].Type, "claims entry type not as expected")
	assert.Equal(t, uint32(1), k.ClaimsArrays[0].ClaimEntries[1].TypeString.ValueCount, "claims value count not as expected")
	assert.Equal(t, ClaimsEntryIDStr, k.ClaimsArrays[0].ClaimEntries[1].ID, "claims entry ID not as expected")
	assert.Equal(t, []LPWSTR{{ClaimsEntryValueStr}}, k.ClaimsArrays[0].ClaimEntries[1].TypeString.Value, "claims value not as expected")
	assert.Equal(t, CompressionFormatNone, m.CompressionFormat, "compression format not as expected")
}

func Test_ClaimsSet_XPressHuffman(t *testing.T) {
	b, err := hex.DecodeString(ClaimsSetBytesCompressionFormatXPressHuff)
	if err != nil {
		t.Fatal(err)
	}

	m := &ClaimsSetMetadata{
		ClaimsSetSize:             uint32(len(b)), //nolint:gosec // The value is known to be in range or is truncated on purpose.
		ClaimsSetBytes:            b,
		CompressionFormat:         CompressionFormatXPressHuff,
		UncompressedClaimsSetSize: 696,
	}

	k, err := m.ClaimsSet()
	if err != nil {
		t.Fatalf("error retrieving ClaimsSet %v", err)
	}

	assert.Equal(t, b, m.ClaimsSetBytes, "compressed bytes must not be replaced")
	assert.Equal(t, uint32(1), k.ClaimsArrayCount, "claims array count not as expected")
	assert.Equal(t, uint32(4), k.ClaimsArrays[0].ClaimsCount, "claims count not as expected")

	entries := k.ClaimsArrays[0].ClaimEntries
	assert.Equal(t, "ad://ext/otherIpPhone:88d614eeb8f14355", entries[0].ID)
	assert.Equal(t, []LPWSTR{{"str1"}, {"str2"}, {"str3"}, {"str4"}}, entries[0].TypeString.Value)
	assert.Equal(t, []int64{28}, entries[1].TypeInt64.Value)
	assert.Equal(t, []uint64{655369, 65543, 65542, 65536}, entries[2].TypeUInt64.Value)
	assert.Equal(t, []LPWSTR{{"testuser1"}}, entries[3].TypeString.Value)
}

func Test_ClaimsSet_XPressHuffmanCorrupt(t *testing.T) {
	m := &ClaimsSetMetadata{
		ClaimsSetBytes:            []byte{1, 2, 3},
		CompressionFormat:         CompressionFormatXPressHuff,
		UncompressedClaimsSetSize: 696,
	}

	_, err := m.ClaimsSet()
	assert.Error(t, err)
}

func Test_ClaimsSet_XPressHuffmanUncompressedSizeTooLarge(t *testing.T) {
	b, err := hex.DecodeString(ClaimsSetBytesCompressionFormatXPressHuff)
	if err != nil {
		t.Fatal(err)
	}

	m := &ClaimsSetMetadata{
		ClaimsSetBytes:            b,
		CompressionFormat:         CompressionFormatXPressHuff,
		UncompressedClaimsSetSize: 0xffffffff,
	}

	_, err = m.ClaimsSet()
	assert.ErrorContains(t, err, "exceeds")
}

func Test_EncodedBlob_SizeWithOtherParent(t *testing.T) {
	b, err := hex.DecodeString(TestNDRHeader + "0400000001020304")
	if err != nil {
		t.Fatal(err)
	}

	assert.NotPanics(t, func() {
		err = ndr.NewDecoder(bytes.NewReader(b)).Decode(new(blobInOtherStruct))
	})
	assert.Error(t, err)
}

func TestClaimsSetUnknownClaimTypeHasNoValues(t *testing.T) {
	in := ClaimsSet{ClaimsArrayCount: 1, ClaimsArrays: []ClaimsArray{{ClaimsSourceType: ClaimsSourceTypeAD, ClaimsCount: 2,
		ClaimEntries: []ClaimEntry{
			{ID: "future", Type: 5},
			{ID: "next", Type: ClaimTypeIDInt64, TypeInt64: ClaimTypeInt64{ValueCount: 1, Value: []int64{-7}}},
		}}}}
	b, err := ndr.Marshal(&in)
	require.NoError(t, err)

	var out ClaimsSet
	require.NoError(t, ndr.NewDecoder(bytes.NewReader(b)).Decode(&out))
	entries := out.ClaimsArrays[0].ClaimEntries
	assert.Equal(t, "future", entries[0].ID)
	assert.Equal(t, uint16(5), entries[0].Type)
	assert.Equal(t, []int64{-7}, entries[1].TypeInt64.Value)
}

func TestClaimStringsAreNullTerminated(t *testing.T) {
	in := ClaimEntry{ID: "a", Type: ClaimTypeIDString, TypeString: ClaimTypeString{ValueCount: 1, Value: []LPWSTR{{Value: "bc"}}}}
	b, err := ndr.Marshal(&in)
	require.NoError(t, err)

	enc := hex.EncodeToString(b)
	assert.Contains(t, enc, "02000000"+"00000000"+"02000000"+"61000000")
	assert.Contains(t, enc, "03000000"+"00000000"+"03000000"+"620063000000")

	var out ClaimEntry
	require.NoError(t, ndr.NewDecoder(bytes.NewReader(b)).Decode(&out))
	assert.Equal(t, in, out)
}

func TestClaimsSetBooleanValuesAreULONG64(t *testing.T) {
	in := ClaimsSet{ClaimsArrayCount: 1, ClaimsArrays: []ClaimsArray{{ClaimsSourceType: ClaimsSourceTypeAD, ClaimsCount: 2,
		ClaimEntries: []ClaimEntry{
			{ID: "flag", Type: ClaimsTypeIDBoolean, TypeBool: ClaimTypeBoolean{ValueCount: 2, Value: []uint64{0, 1}}},
			{ID: "next", Type: ClaimsTypeIDBoolean, TypeBool: ClaimTypeBoolean{ValueCount: 1, Value: []uint64{1}}},
		}}}}
	b, err := ndr.Marshal(&in)
	require.NoError(t, err)

	var out ClaimsSet
	require.NoError(t, ndr.NewDecoder(bytes.NewReader(b)).Decode(&out))
	entries := out.ClaimsArrays[0].ClaimEntries
	assert.Equal(t, []bool{false, true}, entries[0].TypeBool.Bools())
	assert.Equal(t, "next", entries[1].ID)
	assert.Equal(t, []bool{true}, entries[1].TypeBool.Bools())
}

type blobInOtherStruct struct {
	N    uint32
	Blob EncodedBlob
}
