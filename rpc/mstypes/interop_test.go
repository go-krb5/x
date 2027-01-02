// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package mstypes

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-krb5/x/rpc/ndr"
)

func TestSambaClaimsSet(t *testing.T) {
	f := loadSamba(t)
	require.NotEmpty(t, f.Claims)

	for _, tc := range f.Claims {
		t.Run(tc.Name, func(t *testing.T) {
			expected := claimsSet(t, tc.Arrays)

			var actual ClaimsSet

			require.NoError(t, ndr.NewDecoder(bytes.NewReader(unhex(t, tc.Set))).Decode(&actual))
			assert.Equal(t, expected, actual)

			b, err := ndr.Marshal(&expected)
			require.NoError(t, err)
			assert.Equal(t, tc.Set, hex.EncodeToString(b))

			for format, data := range tc.Metadata {
				var m ClaimsSetMetadata

				require.NoError(t, ndr.NewDecoder(bytes.NewReader(unhex(t, data))).Decode(&m), format)

				actual, err = m.ClaimsSet()
				require.NoError(t, err, format)
				assert.Equal(t, expected, actual, format)

				b, err = ndr.Marshal(&m)
				require.NoError(t, err, format)
				assert.Equal(t, data, hex.EncodeToString(b), format)
			}
		})
	}
}

func TestSambaLogonInfo(t *testing.T) {
	f := loadSamba(t)

	domain := RPCSID{Revision: 1, SubAuthorityCount: 4, IdentifierAuthority: [6]byte{5: 5}, SubAuthority: []uint32{21, 3167651404, 3865080224, 2280184895}}
	expected := kerbValidationInfo{
		LogOnTime:          FileTime{0xd53e8000, 0x019db1de},
		LogOffTime:         FileTime{0xffffffff, 0x7fffffff},
		KickOffTime:        FileTime{0xffffffff, 0x7fffffff},
		PasswordLastSet:    FileTime{0xe42fe0cb, 0x01c756a2},
		PasswordMustChange: FileTime{0xffffffff, 0x7fffffff},
		EffectiveName:      RPCUnicodeString{18, 18, "testuser1"},
		LogonCount:         216,
		BadPasswordCount:   1,
		UserID:             1105,
		PrimaryGroupID:     513,
		GroupCount:         3,
		GroupIDs:           []GroupMembership{{513, 7}, {1108, 7}, {1109, 0x20000007}},
		UserFlags:          0x20,
		LogonServer:        RPCUnicodeString{8, 10, "ADDC"},
		LogonDomainName:    RPCUnicodeString{8, 10, "TEST"},
		LogonDomainID:      domain,
		UserAccountControl: 0x210,
	}

	full := expected
	full.FullName = RPCUnicodeString{22, 22, "Test1 \u00dcser1"}
	full.UserFlags = 0x220
	full.SIDCount = 2
	full.ExtraSIDs = []KerbSidAndAttributes{
		{RPCSID{1, 1, [6]byte{5: 18}, []uint32{1}}, 7},
		{RPCSID{1, 5, [6]byte{5: 5}, []uint32{21, 1, 2, 3, 4}}, 0x20000007},
	}
	full.ResourceGroupDomainSID = RPCSID{1, 4, [6]byte{5: 5}, []uint32{21, 1284090614, 1146820360, 2580613344}}
	full.ResourceGroupCount = 1
	full.ResourceGroupIDs = []GroupMembership{{1107, 0x20000007}}

	testCases := []struct {
		name     string
		have     string
		expected kerbValidationInfo
	}{
		{"Full", f.LogonInfoFull, full},
		// MS-PAC Section 2.5.
		{"WithoutResourceGroups", f.LogonInfo, expected},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var actual kerbValidationInfo

			require.NoError(t, ndr.NewDecoder(bytes.NewReader(unhex(t, tc.have))).Decode(&actual))
			assert.Equal(t, tc.expected, actual)

			b, err := ndr.Marshal(&tc.expected)
			require.NoError(t, err)
			assert.Equal(t, tc.have, hex.EncodeToString(b))
		})
	}
}

func TestMSPACExample(t *testing.T) {
	// MS-PAC Section 3.1.
	b, err := os.ReadFile("testdata/ms-pac-3.1.hex")
	require.NoError(t, err)

	var k kerbValidationInfo

	require.NoError(t, ndr.NewDecoder(bytes.NewReader(unhex(t, strings.TrimSpace(string(b))))).Decode(&k))

	assert.Equal(t, "lzhu", k.EffectiveName.String())
	assert.Equal(t, uint16(8), k.EffectiveName.MaximumLength)
	assert.Equal(t, "Liqiang(Larry) Zhu", k.FullName.String())
	assert.Equal(t, "ntds2.bat", k.LogonScript.String())
	assert.Empty(t, k.ProfilePath.String())
	assert.Empty(t, k.HomeDirectory.String())
	assert.Empty(t, k.HomeDirectoryDrive.String())
	require.Len(t, k.GroupIDs, 26)
	assert.Equal(t, GroupMembership{RelativeID: 3392609, Attributes: 7}, k.GroupIDs[0])
	assert.Equal(t, "S-1-5-21-397955417-626881126-188441444", k.LogonDomainID.String())
	assert.Len(t, k.ExtraSIDs, int(k.SIDCount))
}

func TestSambaDeviceInfo(t *testing.T) {
	data := loadSamba(t).DeviceInfo

	var d pacDeviceInfo

	require.NoError(t, ndr.NewDecoder(bytes.NewReader(unhex(t, data))).Decode(&d))

	assert.Equal(t, uint32(1200), d.UserID)
	assert.Equal(t, "S-1-5-21-1-2-3", d.AccountDomainID.String())
	assert.Equal(t, []GroupMembership{{515, 7}}, d.AccountGroupIDs)
	require.Len(t, d.ExtraSIDs, 1)
	assert.Equal(t, "S-1-18-1", d.ExtraSIDs[0].SID.String())
	require.Len(t, d.DomainGroup, 2)
	assert.Equal(t, "S-1-5-21-4-5-6", d.DomainGroup[0].DomainID.String())
	assert.Equal(t, []GroupMembership{{1300, 7}, {1301, 7}}, d.DomainGroup[0].GroupIDs)
	assert.Equal(t, "S-1-5-21-7-8-9-10-11", d.DomainGroup[1].DomainID.String())
	assert.Equal(t, []GroupMembership{{1302, 0x20000007}}, d.DomainGroup[1].GroupIDs)

	b, err := ndr.Marshal(&d)
	require.NoError(t, err)
	assert.Equal(t, data, hex.EncodeToString(b))
}

func TestSambaSIDString(t *testing.T) {
	f := loadSamba(t)
	require.NotEmpty(t, f.SIDs)

	for _, tc := range f.SIDs {
		t.Run(tc.Name, func(t *testing.T) {
			b := unhex(t, tc.Packet)
			// MS-DTYP Section 2.4.2.2.
			r := NewReader(bytes.NewReader(b))

			var (
				s   RPCSID
				err error
			)

			s.Revision, err = r.Uint8()
			require.NoError(t, err)

			s.SubAuthorityCount, err = r.Uint8()
			require.NoError(t, err)

			authority, err := r.ReadBytes(len(s.IdentifierAuthority))
			require.NoError(t, err)
			copy(s.IdentifierAuthority[:], authority)

			for range s.SubAuthorityCount {
				sub, err := r.Uint32()
				require.NoError(t, err)

				s.SubAuthority = append(s.SubAuthority, sub)
			}

			assert.Equal(t, tc.String, s.String())
		})
	}
}

func TestSambaFileTime(t *testing.T) {
	f := loadSamba(t)
	require.NotEmpty(t, f.FileTimes)

	for _, tc := range f.FileTimes {
		t.Run(tc.Name, func(t *testing.T) {
			nt, err := strconv.ParseUint(tc.NTTime, 10, 64)
			require.NoError(t, err)

			ft := FileTime{LowDateTime: uint32(nt), HighDateTime: uint32(nt >> 32)} //nolint:gosec // Split into its halves.
			assert.Equal(t, ft, GetFileTime(ft.Time()))

			if tc.Unix > 0 && nt%10000000 == 0 {
				assert.Equal(t, tc.Unix, ft.Unix())
				assert.Equal(t, tc.Unix, ft.Time().Unix())
			}
		})
	}
}

func TestFileTimeUnix(t *testing.T) {
	testCases := []struct {
		name     string
		have     int64
		expected int64
	}{
		{"FirstTick", 1, -11644473600},
		{"TickBeforeUnixEpoch", 116444735999999999, -1},
		{"UnixEpoch", 116444736000000000, 0},
		{"TickAfterUnixEpoch", 116444736000000001, 0},
		{"TickBeforeSecond", 116444736009999999, 0},
		{"Never", 0x7fffffffffffffff, 910692730085},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ft := FileTime{LowDateTime: uint32(tc.have), HighDateTime: uint32(tc.have >> 32)} //nolint:gosec // Split into its halves.
			assert.Equal(t, tc.expected, ft.Unix())
			assert.Equal(t, tc.expected, ft.Time().Unix())
		})
	}
}

func TestNewRPCUnicodeString(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected RPCUnicodeString
		err      string
	}{
		{"Empty", "", RPCUnicodeString{}, ""},
		{"ASCII", "user", RPCUnicodeString{8, 8, "user"}, ""},
		{"SurrogatePair", "\U0001F511", RPCUnicodeString{4, 4, "\U0001F511"}, ""},
		{"Longest", strings.Repeat("a", 32767), RPCUnicodeString{65534, 65534, strings.Repeat("a", 32767)}, ""},
		{"TooLong", strings.Repeat("a", 32768), RPCUnicodeString{}, "string of 65536 bytes is too long for an RPC_UNICODE_STRING"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := NewRPCUnicodeString(tc.have)
			if tc.err != "" {
				require.EqualError(t, err, tc.err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, actual)

			b, err := ndr.Marshal(&actual)
			require.NoError(t, err)

			var decoded RPCUnicodeString

			require.NoError(t, ndr.NewDecoder(bytes.NewReader(b)).Decode(&decoded))
			assert.Equal(t, tc.expected, decoded)
		})
	}
}

func TestMarshalInconsistent(t *testing.T) {
	testCases := []struct {
		name     string
		have     any
		expected string
	}{
		// MS-DTYP Section 2.3.10.
		{"UnicodeStringWithoutLength", &RPCUnicodeString{Value: "user"}, "gives a maximum count of 0 but there are 4 elements"},
		// MS-DTYP Section 2.4.2.3.
		{"SIDCount", &RPCSID{Revision: 1, SubAuthorityCount: 2, SubAuthority: []uint32{1}}, "gives a maximum count of 2 but there are 1 elements"},
		{"SIDRevision", &RPCSID{Revision: 2}, "value 2 is not in the range 1 to 1"},
		{"SIDTooLong", &RPCSID{Revision: 1, SubAuthorityCount: 16, SubAuthority: make([]uint32, 16)}, "value 16 is not in the range 0 to 15"},
		// MS-PAC Section 2.2.3.
		{"DomainGroupCount", &DomainGroupMembership{GroupCount: 1}, "gives a count of 1 but there are no elements"},
		// MS-ADTS Section 2.2.18.5.
		{"ClaimWithoutValues", &ClaimsSet{ClaimsArrayCount: 1, ClaimsArrays: []ClaimsArray{{ClaimsCount: 1, ClaimEntries: []ClaimEntry{{Type: ClaimTypeIDInt64}}}}},
			"value 0 is not in the range 1 to 10485760"},
		// MS-ADTS Section 2.2.18.7.
		{"SetWithoutArrays", new(ClaimsSet), "value 0 is not in the range 1 to 4294967295"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ndr.Marshal(tc.have)
			require.ErrorContains(t, err, tc.expected)
		})
	}
}

func TestSambaDecodesOurEncoding(t *testing.T) {
	if os.Getenv("INTEROP") != "1" {
		t.Skip("set INTEROP=1 to run Samba in a container")
	}

	f := loadSamba(t)
	in := map[string]sambaItem{}
	marshal := func(name, kind string, v any) {
		b, err := ndr.Marshal(v)
		require.NoError(t, err)

		in[name] = sambaItem{Type: kind, Data: hex.EncodeToString(b)}
	}

	for _, c := range f.Claims {
		s := claimsSet(t, c.Arrays)
		marshal("Set"+c.Name, "claims_set", &s)

		b := unhex(t, in["Set"+c.Name].Data)
		marshal("Metadata"+c.Name, "claims_set_metadata", &ClaimsSetMetadata{
			ClaimsSetSize: uint32(len(b)), ClaimsSetBytes: b, UncompressedClaimsSetSize: uint32(len(b)), //nolint:gosec // The fixture is small.
		})
	}

	var d pacDeviceInfo

	require.NoError(t, ndr.NewDecoder(bytes.NewReader(unhex(t, f.DeviceInfo))).Decode(&d))
	marshal("DeviceInfo", "device_info", &d)

	for name, data := range map[string]string{"LogonInfo": f.LogonInfo, "LogonInfoFull": f.LogonInfoFull} {
		var k kerbValidationInfo

		require.NoError(t, ndr.NewDecoder(bytes.NewReader(unhex(t, data))).Decode(&k))
		marshal(name, "logon_info", &k)
	}

	results := verifySamba(t, in)
	require.Len(t, results, len(in))

	for name, r := range results {
		t.Run(name, func(t *testing.T) {
			assert.Empty(t, r.Error)
			assert.Equal(t, in[name].Data, r.Data)
		})
	}
}

func claimsSet(t *testing.T, arrays []sambaClaims) ClaimsSet {
	t.Helper()

	s := ClaimsSet{ClaimsArrayCount: uint32(len(arrays))} //nolint:gosec // The fixture is small.

	for _, a := range arrays {
		ca := ClaimsArray{ClaimsSourceType: a.Source, ClaimsCount: uint32(len(a.Entries))} //nolint:gosec // The fixture is small.

		for _, e := range a.Entries {
			ce, n := ClaimEntry{ID: e.ID, Type: e.Type}, uint32(len(e.Values)) //nolint:gosec // The fixture is small.

			switch e.Type {
			case ClaimTypeIDInt64:
				ce.TypeInt64.ValueCount = n
			case ClaimTypeIDUInt64:
				ce.TypeUInt64.ValueCount = n
			case ClaimTypeIDString:
				ce.TypeString.ValueCount = n
			case ClaimsTypeIDBoolean:
				ce.TypeBool.ValueCount = n
			}

			for _, v := range e.Values {
				switch e.Type {
				case ClaimTypeIDInt64:
					i, err := strconv.ParseInt(v, 10, 64)
					require.NoError(t, err)

					ce.TypeInt64.Value = append(ce.TypeInt64.Value, i)
				case ClaimTypeIDUInt64, ClaimsTypeIDBoolean:
					u, err := strconv.ParseUint(v, 10, 64)
					require.NoError(t, err)

					if e.Type == ClaimTypeIDUInt64 {
						ce.TypeUInt64.Value = append(ce.TypeUInt64.Value, u)
					} else {
						ce.TypeBool.Value = append(ce.TypeBool.Value, u)
					}
				case ClaimTypeIDString:
					ce.TypeString.Value = append(ce.TypeString.Value, LPWSTR{Value: v})
				}
			}

			ca.ClaimEntries = append(ca.ClaimEntries, ce)
		}

		s.ClaimsArrays = append(s.ClaimsArrays, ca)
	}

	return s
}

func loadSamba(t *testing.T) (f sambaFixtures) {
	t.Helper()

	b, err := os.ReadFile("testdata/samba.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &f))

	return f
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()

	b, err := hex.DecodeString(s)
	require.NoError(t, err)

	return b
}

func verifySamba(t *testing.T, in map[string]sambaItem) map[string]sambaResult {
	t.Helper()

	b, err := json.Marshal(in)
	require.NoError(t, err)

	var stderr bytes.Buffer

	cmd := exec.Command("docker", "run", "--rm", "-i", "--entrypoint", "python3", "go-krb5-x-interop", "/src/verify.py")
	cmd.Stdin = bytes.NewReader(b)
	cmd.Stderr = &stderr

	b, err = cmd.Output()
	require.NoError(t, err, stderr.String())

	var out map[string]sambaResult

	require.NoError(t, json.Unmarshal(b, &out))

	return out
}

type sambaFixtures struct {
	Claims []struct {
		Name     string            `json:"name"`
		Arrays   []sambaClaims     `json:"arrays"`
		Set      string            `json:"set"`
		Metadata map[string]string `json:"metadata"`
	} `json:"claims"`
	LogonInfo     string `json:"logon_info"`
	LogonInfoFull string `json:"logon_info_full"`
	DeviceInfo    string `json:"device_info"`
	SIDs          []struct {
		Name   string `json:"name"`
		String string `json:"string"`
		Packet string `json:"packet"`
	} `json:"sids"`
	FileTimes []struct {
		Name   string `json:"name"`
		NTTime string `json:"nttime"`
		Unix   int64  `json:"unix"`
	} `json:"file_times"`
}

type sambaClaims struct {
	Source  uint16 `json:"source"`
	Entries []struct {
		ID     string   `json:"id"`
		Type   uint16   `json:"type"`
		Values []string `json:"values"`
	} `json:"entries"`
}

type kerbValidationInfo struct {
	LogOnTime              FileTime
	LogOffTime             FileTime
	KickOffTime            FileTime
	PasswordLastSet        FileTime
	PasswordCanChange      FileTime
	PasswordMustChange     FileTime
	EffectiveName          RPCUnicodeString
	FullName               RPCUnicodeString
	LogonScript            RPCUnicodeString
	ProfilePath            RPCUnicodeString
	HomeDirectory          RPCUnicodeString
	HomeDirectoryDrive     RPCUnicodeString
	LogonCount             uint16
	BadPasswordCount       uint16
	UserID                 uint32
	PrimaryGroupID         uint32
	GroupCount             uint32
	GroupIDs               []GroupMembership `ndr:"pointer,conformant,size_is:GroupCount"`
	UserFlags              uint32
	UserSessionKey         UserSessionKey
	LogonServer            RPCUnicodeString
	LogonDomainName        RPCUnicodeString
	LogonDomainID          RPCSID `ndr:"pointer"`
	Reserved1              [2]uint32
	UserAccountControl     uint32
	SubAuthStatus          uint32
	LastSuccessfulILogon   FileTime
	LastFailedILogon       FileTime
	FailedILogonCount      uint32
	Reserved3              uint32
	SIDCount               uint32
	ExtraSIDs              []KerbSidAndAttributes `ndr:"pointer,conformant,size_is:SIDCount"`
	ResourceGroupDomainSID RPCSID                 `ndr:"pointer"`
	ResourceGroupCount     uint32
	ResourceGroupIDs       []GroupMembership `ndr:"pointer,conformant,size_is:ResourceGroupCount"`
}

type pacDeviceInfo struct {
	UserID            uint32
	PrimaryGroupID    uint32
	AccountDomainID   RPCSID `ndr:"pointer"`
	AccountGroupCount uint32
	AccountGroupIDs   []GroupMembership `ndr:"pointer,conformant,size_is:AccountGroupCount"`
	SIDCount          uint32
	ExtraSIDs         []KerbSidAndAttributes `ndr:"pointer,conformant,size_is:SIDCount"`
	DomainGroupCount  uint32
	DomainGroup       []DomainGroupMembership `ndr:"pointer,conformant,size_is:DomainGroupCount"`
}

type sambaItem struct {
	Type string `json:"type"`
	Data string `json:"data"`
}

type sambaResult struct {
	Data  string `json:"data"`
	Error string `json:"error"`
}
