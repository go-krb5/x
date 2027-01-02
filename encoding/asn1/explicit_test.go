// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package asn1

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUnmarshalExplicitFieldMustFillItsTag(t *testing.T) {
	der := []byte{0x30, 0x0a, 0xa0, 0x08, 0x02, 0x01, 0x01, 0xa1, 0x03, 0x02, 0x01, 0x02}

	var v explicitSiblings

	_, err := Unmarshal(der, &v)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "explicit tag")
}

func TestExplicitClassesRoundTrip(t *testing.T) {
	testCases := []struct {
		name     string
		params   string
		expected []byte
	}{
		// X.690 Section 8.14.
		{"ShouldHandleContextSpecific", "explicit,tag:3", []byte{0xa3, 0x03, 0x02, 0x01, 0x05}},
		{"ShouldHandleApplication", "explicit,application,tag:3", []byte{0x63, 0x03, 0x02, 0x01, 0x05}},
		{"ShouldHandlePrivate", "explicit,private,tag:3", []byte{0xe3, 0x03, 0x02, 0x01, 0x05}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := MarshalWithParams(5, tc.params)
			require.NoError(t, err)
			require.Equal(t, tc.expected, b)

			var actual int

			rest, err := UnmarshalWithParams(b, &actual, tc.params)
			require.NoError(t, err)
			assert.Empty(t, rest)
			assert.Equal(t, 5, actual)
		})
	}
}

func TestExplicitPrivateOptionalRoundTrip(t *testing.T) {
	expected := explicitPrivateOptional{A: 5, B: 6}

	b, err := Marshal(expected)
	require.NoError(t, err)

	var actual explicitPrivateOptional

	_, err = Unmarshal(b, &actual)
	require.NoError(t, err)
	assert.Equal(t, expected, actual)
}

func TestUnmarshalExplicitPrivateRejectsOtherClass(t *testing.T) {
	var actual int

	_, err := UnmarshalWithParams([]byte{0xa3, 0x03, 0x02, 0x01, 0x05}, &actual, "explicit,private,tag:3")

	require.ErrorContains(t, err, "explicitly tagged member didn't match")
}

func TestUnmarshalTopLevelExplicitMayEndEarly(t *testing.T) {
	der := []byte{0x60, 0x0e, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02, 0x01, 0x00, 0xab}

	var oid ObjectIdentifier

	rest, err := UnmarshalWithParams(der, &oid, "application,explicit,tag:0")
	require.NoError(t, err)
	assert.Equal(t, ObjectIdentifier{1, 2, 840, 113554, 1, 2, 2}, oid)
	assert.Equal(t, []byte{0x01, 0x00, 0xab}, rest)
}

type explicitSiblings struct {
	A int `asn1:"explicit,tag:0"`
	B int `asn1:"explicit,tag:1"`
}

type explicitPrivateOptional struct {
	A int `asn1:"optional,explicit,private,tag:3"`
	B int `asn1:"optional,tag:9"`
}
