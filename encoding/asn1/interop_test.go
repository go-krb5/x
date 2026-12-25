// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package asn1

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"math/big"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMITKerberosEncodings(t *testing.T) {
	var f struct {
		Encodings map[string]string `json:"encodings"`
	}

	readFixture(t, "mit.json", &f)

	const realm = "ATHENA.MIT.EDU"

	var (
		when  = time.Date(1994, 6, 10, 6, 3, 17, 0, time.UTC)
		name  = krbPrincipalName{Type: 1, String: []string{"hftsai", "extra"}}
		key   = krbEncryptionKey{Type: 1, Value: []byte("12345678")}
		enc   = krbEncryptedData{KVNO: 5, Cipher: []byte("krbASN.1 test message")}
		addr  = krbHostAddress{Type: 2, Address: []byte{18, 208, 0, 35}}
		addrs = []krbHostAddress{addr, addr}
		ad    = krbAuthorizationData{Type: 1, Data: []byte("foobar")}
		ads   = []krbAuthorizationData{ad, ad}
		pa    = krbPAData{Type: 13, Value: []byte("pa-data")}
		pas   = []krbPAData{pa, pa}
		last  = krbLastReq{Type: -5, Value: when}
		flags = func(b ...byte) BitString { return BitString{Bytes: b, BitLength: 32} }
	)

	var ticket RawValue

	_, err := Unmarshal(fromHex(t, f.Encodings["ticket"]), &ticket)
	require.NoError(t, err)

	wrapped := func(tag int) (v RawValue) {
		v = RawValue{Class: ClassContextSpecific, Tag: tag, IsCompound: true, Bytes: ticket.FullBytes}

		b, err := Marshal(v)
		require.NoError(t, err)

		v.FullBytes = b

		return v
	}

	options, all := flags(0xfe, 0xdc, 0xba, 0x90), flags(0xfe, 0xdc, 0xba, 0x98)
	body := krbKDCReqBody{Options: options, CName: name, Realm: realm, SName: name, From: when, Till: when, RTime: when,
		Nonce: 42, EType: []int32{0, 1}, Addresses: addrs, AuthzData: enc, Tickets: []RawValue{ticket, ticket}}
	bodyServer := krbKDCReqBody{Options: options, Realm: realm, SName: name, Till: when, Nonce: 42, EType: []int32{0, 1}}

	testCases := []struct {
		name     string
		have     string
		params   string
		expected any
	}{
		{"Ticket", "ticket", "application,explicit,tag:1", krbTicket{5, realm, name, enc}},
		{"EncryptionKey", "keyblock", "", key},
		{"EncryptedData", "enc_data", "", enc},
		{"EncryptedDataLargeKVNO", "enc_data(MSB-set kvno)", "", krbEncryptedData{KVNO: -0x1000000, Cipher: enc.Cipher}},
		{"EncryptedDataLargestKVNO", "enc_data(kvno=-1)", "", krbEncryptedData{KVNO: -1, Cipher: enc.Cipher}},
		{"AuthorizationData", "authorization_data", "", ads},
		{"PADataSequence", "padata_sequence", "", pas},
		{"Authenticator", "authenticator", "application,explicit,tag:2", krbAuthenticator{VNO: 5, CRealm: realm, CName: name,
			Checksum: krbChecksum{1, []byte("1234")}, CUSec: 123456, CTime: when, SubKey: key, SeqNumber: 17, AuthzData: ads}},
		{"AuthenticatorWithoutOptionals", "authenticator(optionals NULL)", "application,explicit,tag:2",
			krbAuthenticator{VNO: 5, CRealm: realm, CName: name, CUSec: 123456, CTime: when}},
		{"EncTicketPart", "enc_tkt_part", "application,explicit,tag:3", krbEncTicketPart{Flags: all, Key: key, CRealm: realm, CName: name,
			Transited: krbAuthorizationData{1, []byte("EDU,MIT.,ATHENA.,WASHINGTON.EDU,CS.")}, AuthTime: when, StartTime: when,
			EndTime: when, RenewTill: when, CAddr: addrs, AuthzData: ads}},
		{"EncTicketPartWithoutOptionals", "enc_tkt_part(optionals NULL)", "application,explicit,tag:3", krbEncTicketPart{Flags: all, Key: key, CRealm: realm,
			CName: name, Transited: krbAuthorizationData{1, []byte("EDU,MIT.,ATHENA.,WASHINGTON.EDU,CS.")}, AuthTime: when,
			EndTime: when}},
		{"EncKDCRepPart", "enc_kdc_rep_part", "application,explicit,tag:26", krbEncKDCRepPart{Key: key, LastReq: []krbLastReq{last, last},
			Nonce: 42, KeyExp: when, Flags: all, AuthTime: when, StartTime: when, EndTime: when, RenewTill: when,
			SRealm: realm, SName: name, CAddr: addrs}},
		{"ASReq", "as_req", "application,explicit,tag:10", krbKDCReq{5, 10, pas, body}},
		{"TGSReq", "tgs_req", "application,explicit,tag:12", krbKDCReq{5, 12, pas, body}},
		{"ASReqWithoutOptionals", "as_req(optionals NULL except server)", "application,explicit,tag:10", krbKDCReq{5, 10, nil, bodyServer}},
		{"KDCReqBody", "kdc_req_body", "", body},
		{"KDCReqBodyWithoutOptionals", "kdc_req_body(optionals NULL except server)", "", bodyServer},
		{"ASRep", "as_rep", "application,explicit,tag:11", krbKDCRep{5, 11, pas, realm, name, wrapped(5), enc}},
		{"TGSRepWithoutOptionals", "tgs_rep(optionals NULL)", "application,explicit,tag:13", krbKDCRep{5, 13, nil, realm, name, wrapped(5), enc}},
		{"APReq", "ap_req", "application,explicit,tag:14", krbAPReq{5, 14, all, wrapped(3), enc}},
		{"APRep", "ap_rep", "application,explicit,tag:15", krbAPRep{5, 15, enc}},
		{"EncAPRepPart", "ap_rep_enc_part", "application,explicit,tag:27", krbEncAPRepPart{when, 123456, key, 17}},
		{"EncAPRepPartWithoutOptionals", "ap_rep_enc_part(optionals NULL)", "application,explicit,tag:27", krbEncAPRepPart{CTime: when, CUSec: 123456}},
		{"KRBError", "error", "application,explicit,tag:30", krbError{PVNO: 5, MsgType: 30, CTime: when, CUSec: 123456, STime: when,
			SUSec: 123456, ErrorCode: 60, CRealm: realm, CName: name, Realm: realm, SName: name, EText: "krb5data",
			EData: []byte("krb5data")}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			data := f.Encodings[tc.have]
			require.NotEmpty(t, data)

			actual := reflect.New(reflect.TypeOf(tc.expected))

			rest, err := UnmarshalWithParams(fromHex(t, data), actual.Interface(), tc.params, WithUnmarshalAllowTypeGeneralString(true))
			require.NoError(t, err)
			assert.Empty(t, rest)
			assert.Equal(t, tc.expected, actual.Elem().Interface())

			b, err := MarshalWithParams(tc.expected, tc.params, WithMarshalSliceAllowStrings(true), WithMarshalSlicePreserveTypes(true))
			require.NoError(t, err)
			assert.Equal(t, data, hex.EncodeToString(b))
		})
	}
}

func TestOpenSSLPrimitives(t *testing.T) {
	var f struct {
		Cases []opensslCase `json:"cases"`
	}

	readFixture(t, "openssl.json", &f)
	require.NotEmpty(t, f.Cases)

	for _, tc := range f.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			have, params := tc.value(t)

			b, err := MarshalWithParams(have, params)
			require.NoError(t, err)

			if tc.DER == "" {
				sum := sha256.Sum256(b)
				assert.Equal(t, tc.SHA256, hex.EncodeToString(sum[:]))
			} else {
				assert.Equal(t, tc.DER, hex.EncodeToString(b))
			}

			actual := reflect.New(reflect.TypeOf(have))
			_, err = UnmarshalWithParams(b, actual.Interface(), params, WithUnmarshalAllowTypeGeneralString(true))
			require.NoError(t, err)
			assert.Equal(t, have, actual.Elem().Interface())

			if tc.Type == "integer" {
				var n *big.Int

				_, err = Unmarshal(b, &n)
				require.NoError(t, err)
				assert.Equal(t, tc.Value, n.String())
			}
		})
	}
}

func TestMarshalTimeIsUTC(t *testing.T) {
	testCases := []struct {
		name     string
		have     time.Time
		params   string
		expected string
	}{
		// RFC 4120 Section 5.2.3.
		{"GeneralizedTime", time.Date(1985, 11, 6, 21, 6, 27, 0, time.UTC), "generalized", "\x18\x0f19851106210627Z"},
		// X.690 Section 11.7.1.
		{"GeneralizedTimeEast", time.Date(1985, 11, 6, 22, 6, 27, 0, time.FixedZone("", 3600)), "generalized", "\x18\x0f19851106210627Z"},
		{"GeneralizedTimeWest", time.Date(1985, 11, 6, 13, 6, 27, 0, PST), "generalized", "\x18\x0f19851106210627Z"},
		// X.690 Section 11.8.1.
		{"UTCTimeEast", time.Date(1985, 11, 6, 22, 6, 27, 0, time.FixedZone("", 3600)), "utc", "\x17\x0d851106210627Z"},
		{"UTCTimeYearOfUTC", time.Date(2050, 1, 1, 0, 30, 0, 0, time.FixedZone("", 3600)), "", "\x17\x0d491231233000Z"},
		{"GeneralizedTimeYearOfUTC", time.Date(2049, 12, 31, 23, 30, 0, 0, PST), "", "\x18\x0f20500101073000Z"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := MarshalWithParams(tc.have, tc.params)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, string(actual))
		})
	}
}

func TestParseBase128Limits(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected ObjectIdentifier
		err      string
	}{
		{"LargestArc32Bits", "883787ffffff7f", ObjectIdentifier{2, 999, 1<<31 - 1}, ""},
		{"ArcOverflow", "8837818080808080808080 00", nil, "asn1: structure error: base 128 integer too large"},
		{"NotMinimal", "883780 01", nil, "asn1: syntax error: integer is not minimally encoded"},
		{"Truncated", "8837ff", nil, "asn1: syntax error: truncated base 128 integer"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := parseObjectIdentifier(fromHex(t, strings.ReplaceAll(tc.have, " ", "")))
			if tc.err != "" {
				require.EqualError(t, err, tc.err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, actual)
		})
	}
}

type (
	krbPrincipalName struct {
		Type   int32    `asn1:"explicit,tag:0"`
		String []string `asn1:"general,explicit,tag:1"`
	}
	krbEncryptionKey struct {
		Type  int32  `asn1:"explicit,tag:0"`
		Value []byte `asn1:"explicit,tag:1"`
	}
	krbChecksum struct {
		Type  int32  `asn1:"explicit,tag:0"`
		Value []byte `asn1:"explicit,tag:1"`
	}
	krbEncryptedData struct {
		EType  int32  `asn1:"explicit,tag:0"`
		KVNO   int64  `asn1:"optional,explicit,tag:1"`
		Cipher []byte `asn1:"explicit,tag:2"`
	}
	krbHostAddress struct {
		Type    int32  `asn1:"explicit,tag:0"`
		Address []byte `asn1:"explicit,tag:1"`
	}
	krbAuthorizationData struct {
		Type int32  `asn1:"explicit,tag:0"`
		Data []byte `asn1:"explicit,tag:1"`
	}
	krbPAData struct {
		Type  int32  `asn1:"explicit,tag:1"`
		Value []byte `asn1:"explicit,tag:2"`
	}
	krbLastReq struct {
		Type  int32     `asn1:"explicit,tag:0"`
		Value time.Time `asn1:"generalized,explicit,tag:1"`
	}
	krbTicket struct {
		VNO     int              `asn1:"explicit,tag:0"`
		Realm   string           `asn1:"general,explicit,tag:1"`
		SName   krbPrincipalName `asn1:"explicit,tag:2"`
		EncPart krbEncryptedData `asn1:"explicit,tag:3"`
	}
	krbAuthenticator struct {
		VNO       int                    `asn1:"explicit,tag:0"`
		CRealm    string                 `asn1:"general,explicit,tag:1"`
		CName     krbPrincipalName       `asn1:"explicit,tag:2"`
		Checksum  krbChecksum            `asn1:"optional,explicit,tag:3"`
		CUSec     int                    `asn1:"explicit,tag:4"`
		CTime     time.Time              `asn1:"generalized,explicit,tag:5"`
		SubKey    krbEncryptionKey       `asn1:"optional,explicit,tag:6"`
		SeqNumber int64                  `asn1:"optional,explicit,tag:7"`
		AuthzData []krbAuthorizationData `asn1:"optional,explicit,tag:8"`
	}
	krbEncTicketPart struct {
		Flags     BitString              `asn1:"explicit,tag:0"`
		Key       krbEncryptionKey       `asn1:"explicit,tag:1"`
		CRealm    string                 `asn1:"general,explicit,tag:2"`
		CName     krbPrincipalName       `asn1:"explicit,tag:3"`
		Transited krbAuthorizationData   `asn1:"explicit,tag:4"`
		AuthTime  time.Time              `asn1:"generalized,explicit,tag:5"`
		StartTime time.Time              `asn1:"generalized,explicit,optional,tag:6"`
		EndTime   time.Time              `asn1:"generalized,explicit,tag:7"`
		RenewTill time.Time              `asn1:"generalized,explicit,optional,tag:8"`
		CAddr     []krbHostAddress       `asn1:"optional,explicit,tag:9"`
		AuthzData []krbAuthorizationData `asn1:"optional,explicit,tag:10"`
	}
	krbEncKDCRepPart struct {
		Key       krbEncryptionKey `asn1:"explicit,tag:0"`
		LastReq   []krbLastReq     `asn1:"explicit,tag:1"`
		Nonce     int64            `asn1:"explicit,tag:2"`
		KeyExp    time.Time        `asn1:"generalized,explicit,optional,tag:3"`
		Flags     BitString        `asn1:"explicit,tag:4"`
		AuthTime  time.Time        `asn1:"generalized,explicit,tag:5"`
		StartTime time.Time        `asn1:"generalized,explicit,optional,tag:6"`
		EndTime   time.Time        `asn1:"generalized,explicit,tag:7"`
		RenewTill time.Time        `asn1:"generalized,explicit,optional,tag:8"`
		SRealm    string           `asn1:"general,explicit,tag:9"`
		SName     krbPrincipalName `asn1:"explicit,tag:10"`
		CAddr     []krbHostAddress `asn1:"optional,explicit,tag:11"`
	}
	krbKDCReqBody struct {
		Options   BitString        `asn1:"explicit,tag:0"`
		CName     krbPrincipalName `asn1:"optional,explicit,tag:1"`
		Realm     string           `asn1:"general,explicit,tag:2"`
		SName     krbPrincipalName `asn1:"optional,explicit,tag:3"`
		From      time.Time        `asn1:"generalized,explicit,optional,tag:4"`
		Till      time.Time        `asn1:"generalized,explicit,tag:5"`
		RTime     time.Time        `asn1:"generalized,explicit,optional,tag:6"`
		Nonce     int64            `asn1:"explicit,tag:7"`
		EType     []int32          `asn1:"explicit,tag:8"`
		Addresses []krbHostAddress `asn1:"optional,explicit,tag:9"`
		AuthzData krbEncryptedData `asn1:"optional,explicit,tag:10"`
		Tickets   []RawValue       `asn1:"optional,explicit,tag:11"`
	}
	krbKDCReq struct {
		PVNO    int           `asn1:"explicit,tag:1"`
		MsgType int           `asn1:"explicit,tag:2"`
		PAData  []krbPAData   `asn1:"optional,explicit,tag:3"`
		Body    krbKDCReqBody `asn1:"explicit,tag:4"`
	}
	krbKDCRep struct {
		PVNO    int              `asn1:"explicit,tag:0"`
		MsgType int              `asn1:"explicit,tag:1"`
		PAData  []krbPAData      `asn1:"optional,explicit,tag:2"`
		CRealm  string           `asn1:"general,explicit,tag:3"`
		CName   krbPrincipalName `asn1:"explicit,tag:4"`
		Ticket  RawValue         `asn1:"explicit,tag:5"`
		EncPart krbEncryptedData `asn1:"explicit,tag:6"`
	}
	krbAPReq struct {
		PVNO          int              `asn1:"explicit,tag:0"`
		MsgType       int              `asn1:"explicit,tag:1"`
		Options       BitString        `asn1:"explicit,tag:2"`
		Ticket        RawValue         `asn1:"explicit,tag:3"`
		Authenticator krbEncryptedData `asn1:"explicit,tag:4"`
	}
	krbAPRep struct {
		PVNO    int              `asn1:"explicit,tag:0"`
		MsgType int              `asn1:"explicit,tag:1"`
		EncPart krbEncryptedData `asn1:"explicit,tag:2"`
	}
	krbEncAPRepPart struct {
		CTime     time.Time        `asn1:"generalized,explicit,tag:0"`
		CUSec     int              `asn1:"explicit,tag:1"`
		SubKey    krbEncryptionKey `asn1:"optional,explicit,tag:2"`
		SeqNumber int64            `asn1:"optional,explicit,tag:3"`
	}
	krbError struct {
		PVNO      int              `asn1:"explicit,tag:0"`
		MsgType   int              `asn1:"explicit,tag:1"`
		CTime     time.Time        `asn1:"generalized,explicit,optional,tag:2"`
		CUSec     int              `asn1:"optional,explicit,tag:3"`
		STime     time.Time        `asn1:"generalized,explicit,tag:4"`
		SUSec     int              `asn1:"explicit,tag:5"`
		ErrorCode int32            `asn1:"explicit,tag:6"`
		CRealm    string           `asn1:"general,explicit,optional,tag:7"`
		CName     krbPrincipalName `asn1:"optional,explicit,tag:8"`
		Realm     string           `asn1:"general,explicit,tag:9"`
		SName     krbPrincipalName `asn1:"explicit,tag:10"`
		EText     string           `asn1:"general,explicit,optional,tag:11"`
		EData     []byte           `asn1:"optional,explicit,tag:12"`
	}
)

type opensslCase struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Value  string `json:"value"`
	Repeat int    `json:"repeat"`
	DER    string `json:"der"`
	SHA256 string `json:"sha256"`
}

func (c opensslCase) value(t *testing.T) (value any, params string) { //nolint:gocyclo // One case for each type.
	t.Helper()

	switch c.Type {
	case "integer":
		return atoi(t, c.Value), ""
	case "generalstring":
		return strings.Repeat(c.Value, max(c.Repeat, 1)), "general"
	case "utf8string":
		return c.Value, "utf8"
	case "ia5string":
		return c.Value, "ia5"
	case "generalizedtime":
		v, err := time.Parse("20060102150405Z", c.Value)
		require.NoError(t, err)

		return v, "generalized"
	case "octetstring":
		return fromHex(t, c.Value), ""
	case "bitstring":
		b := fromHex(t, c.Value)

		return BitString{Bytes: b, BitLength: 8 * len(b)}, ""
	case "boolean":
		return c.Value == "true", ""
	case "enumerated":
		return Enumerated(atoi(t, c.Value)), ""
	case "oid":
		var oid ObjectIdentifier

		for _, arc := range strings.Split(c.Value, ".") {
			n := atoi(t, arc)
			if n > math.MaxInt {
				t.Skipf("the arc %d doesn't fit in an int of this platform", n)
			}

			oid = append(oid, int(n))
		}

		return oid, ""
	case "explicit":
		return atoi(t, c.Value), "explicit,tag:0"
	case "explicit application 30":
		return atoi(t, c.Value), "application,explicit,tag:30"
	case "explicit application 31":
		return atoi(t, c.Value), "application,explicit,tag:31"
	case "implicit":
		return atoi(t, c.Value), "tag:1"
	}

	require.Fail(t, "unexpected type", c.Type)

	return nil, ""
}

func atoi(t *testing.T, s string) int64 {
	t.Helper()

	i, err := strconv.ParseInt(s, 10, 64)
	require.NoError(t, err)

	return i
}

func readFixture(t *testing.T, name string, v any) {
	t.Helper()

	b, err := os.ReadFile("testdata/" + name)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, v))
}

func fromHex(t *testing.T, s string) []byte {
	t.Helper()

	b, err := hex.DecodeString(s)
	require.NoError(t, err)

	return b
}
