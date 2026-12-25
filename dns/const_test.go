// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package dns

import "net"

var exampleZone = map[string][]net.SRV{
	"_foobar._tcp.example.com.": {
		{Priority: 0, Weight: 1, Port: 9, Target: "old-slow-box.example.com."},
		{Priority: 0, Weight: 3, Port: 9, Target: "new-fast-box.example.com."},
		{Priority: 1, Weight: 0, Port: 9, Target: "sysadmins-box.example.com."},
		{Priority: 1, Weight: 0, Port: 9, Target: "server.example.com."},
	},
	"_other._tcp.example.com.": {{Target: "."}},
}
