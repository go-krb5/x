// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package mstypes

import (
	"encoding/json"
	"os"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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

func loadSamba(t *testing.T) (f sambaFixtures) {
	t.Helper()

	b, err := os.ReadFile("testdata/samba.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &f))

	return f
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
