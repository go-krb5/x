// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOrderedSRVExampleZone(t *testing.T) {
	serveExampleZone(t)

	testCases := []struct {
		name     string
		have     string
		expected [][]string
	}{
		{"FoobarService", "foobar", [][]string{
			{"old-slow-box.example.com.", "new-fast-box.example.com."},
			{"sysadmins-box.example.com.", "server.example.com."},
		}},
		{"OtherServiceIsNotAvailable", "other", nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			count, srvs, err := OrderedSRV(tc.have, "tcp", "example.com")
			require.NoError(t, err)
			require.Len(t, srvs, count)

			i := 1

			for _, expected := range tc.expected {
				var actual []string

				for range expected {
					require.Contains(t, srvs, i)
					actual = append(actual, srvs[i].Target)
					i++
				}

				assert.ElementsMatch(t, expected, actual)
			}

			assert.Equal(t, count, i-1)
		})
	}
}

func TestWeightedOrderFirst(t *testing.T) {
	const trials = 100000

	testCases := []struct {
		name     string
		have     []uint16
		expected float64
		delta    float64
	}{
		// RFC 2782: "make three quarters of the logins go to new-fast-box".
		{"ThreeQuarters", []uint16{3, 1}, 0.75, 0.01},
		{"EqualWeights", []uint16{5, 5}, 0.5, 0.01},
		{"NoWeights", []uint16{0, 0}, 1, 0},
		{"OnlyRecord", []uint16{0}, 1, 0},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var actual int

			for range trials {
				srvs := make([]*net.SRV, len(tc.have))
				for i, w := range tc.have {
					srvs[i] = &net.SRV{Port: uint16(i), Weight: w}
				}

				if weightedOrder(srvs)[1].Port == 0 {
					actual++
				}
			}

			assert.InDelta(t, tc.expected, float64(actual)/trials, tc.delta)
		})
	}
}

func TestSelectSRV(t *testing.T) {
	testCases := []struct {
		name     string
		weights  []uint16
		have     int64
		expected int
	}{
		// RFC 2782: a record of weight 0 has "a very small chance of being selected".
		{"ZeroSelectsWeightZero", []uint16{0, 10}, 0, 0},
		{"OneSelectsWeighted", []uint16{0, 10}, 1, 1},
		{"SumSelectsLast", []uint16{0, 10}, 10 * weightScale, 1},
		{"BoundarySelectsFirst", []uint16{1, 3}, weightScale, 0},
		{"AboveBoundarySelectsSecond", []uint16{1, 3}, weightScale + 1, 1},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			srvs := make([]*net.SRV, len(tc.weights))
			for i, w := range tc.weights {
				srvs[i] = &net.SRV{Weight: w}
			}

			assert.Equal(t, tc.expected, selectSRV(srvs, tc.have))
		})
	}
}

func appendName(b []byte, name string) []byte {
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if label != "" {
			b = append(append(b, byte(len(label))), label...) //nolint:gosec // A label is at most 63 octets.
		}
	}

	return append(b, 0)
}

// answer returns the response to a query for one SRV record set, in the form of RFC 1035 section 4.
func answer(query []byte) []byte {
	var (
		name string
		i    = 12
	)

	for query[i] != 0 {
		n := int(query[i])
		name += string(query[i+1:i+1+n]) + "."
		i += 1 + n
	}

	records := exampleZone[name]

	b := append([]byte{}, query[:2]...)
	b = append(b, 0x85, 0x80, 0, 1)                            // An authoritative answer to one question.
	b = binary.BigEndian.AppendUint16(b, uint16(len(records))) //nolint:gosec // The zone has few records.
	b = append(b, 0, 0, 0, 0)
	b = append(b, query[12:i+5]...)

	for _, r := range records {
		data := binary.BigEndian.AppendUint16(nil, r.Priority)
		data = binary.BigEndian.AppendUint16(data, r.Weight)
		data = binary.BigEndian.AppendUint16(data, r.Port)
		data = appendName(data, r.Target)

		b = append(b, 0xc0, 12, 0, 33, 0, 1, 0, 0, 0, 60)       // The name of the question, SRV, IN and the TTL.
		b = binary.BigEndian.AppendUint16(b, uint16(len(data))) //nolint:gosec // The data is short.
		b = append(b, data...)
	}

	return b
}

func serveExampleZone(t *testing.T) {
	t.Helper()

	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)

	go func() {
		b := make([]byte, 512)

		for {
			n, addr, err := conn.ReadFrom(b)
			if err != nil {
				return
			}

			_, _ = conn.WriteTo(answer(b[:n]), addr)
		}
	}()

	resolver := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "udp", conn.LocalAddr().String())
	}}

	t.Cleanup(func() {
		net.DefaultResolver = resolver

		_ = conn.Close()
	})
}
