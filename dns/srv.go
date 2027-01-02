// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"math/rand"
	"net"
	"sort"
)

// OrderedSRV returns a count of the results and a map keyed on the order they should be used.
// This based on the records' priority and randomised selection based on their relative weighting.
// The function's inputs are the same as those for [net.LookupSRV]
// To use in the correct order:
//
// count, orderedSRV, err := OrderedSRV(service, proto, name)
// i := 1
//
//	for  i <= count {
//	  srv := orderedSRV[i]
//	  // Do something such as dial this SRV. If fails move on the the next or break if it succeeds.
//	  i += 1
//	}
//
// RFC2782 §9 (SHOULD / PARTIAL): the records are looked up and put in order. Without records the caller gets an error,
// and has to try the address of the name itself.
// RFC2782 §10 (MUST / PARTIAL): the Go resolver reads all records of the reply, and asks again over TCP if it is
// truncated. The caller looks up the addresses of the targets.
// RFC4120 §7.2.3.2 (INFO / FULL): with the service "kerberos", the transport and the realm this looks up the KDCs.
// ASVS v5.0.0-13.2.4 (L2 / SCOPE): the targets come from DNS and aren't compared to a list. Do that before connecting
// if you know the names of the servers.
// ASVS v5.0.0-13.2.6 (L3 / PARTIAL): the lookup has the timeouts and retries of the Go resolver. It takes no context,
// so it can't be cancelled or given another timeout.
// ASVS v5.0.0-16.5.2 (L2 / FULL): a lookup that fails is an error, and is never taken for an empty list.
func OrderedSRV(service, proto, name string) (int, map[int]*net.SRV, error) {
	_, addrs, err := net.LookupSRV(service, proto, name)
	if err != nil {
		return 0, make(map[int]*net.SRV), err
	}

	index, osrv := orderSRV(addrs)

	return index, osrv, nil
}

// RFC2782 §8 (INFO / FULL): the port is the one of the record.
func orderSRV(addrs []*net.SRV) (int, map[int]*net.SRV) {
	// Initialise the ordered map.
	var o int

	osrv := make(map[int]*net.SRV)

	prioMap := make(map[int][]*net.SRV, 0)

	for _, srv := range addrs {
		// RFC 2782: a Target of "." means the service is decidedly not available at this domain, so there is nothing to
		// connect to.
		// RFC2782 §5 (INFO / FULL): a target of "." is left out, so there is nothing to connect to if it is the only
		// one.
		if srv.Target == "." {
			continue
		}

		prioMap[int(srv.Priority)] = append(prioMap[int(srv.Priority)], srv)
	}

	priorities := make([]int, 0, len(prioMap))
	for p := range prioMap {
		priorities = append(priorities, p)
	}

	var count int

	// RFC2782 §5 (MUST / FULL): the targets with the lowest priority number come first.
	sort.Ints(priorities)

	for _, p := range priorities {
		tos := weightedOrder(prioMap[p])
		for i, s := range tos {
			count += 1
			osrv[o+i] = s
		}

		o += len(tos)
	}

	return count, osrv
}

// RFC2782 §5 (SHOULD / FULL): targets with the same priority are ordered at random by weight, and those with weight 0
// come before others with a small chance.
func weightedOrder(srvs []*net.SRV) map[int]*net.SRV {
	remaining := make([]*net.SRV, 0, len(srvs))

	// RFC 2782: those with weight 0 are placed at the beginning of the list.
	for _, zero := range []bool{true, false} {
		for _, s := range srvs {
			if (s.Weight == 0) == zero {
				remaining = append(remaining, s)
			}
		}
	}

	var sum int64
	for _, s := range remaining {
		sum += int64(s.Weight)
	}

	osrv := make(map[int]*net.SRV, len(remaining))

	for o := 1; len(remaining) > 0; o++ {
		i := selectSRV(remaining, rand.Int63n(sum*weightScale+1)) //nolint:gosec // Balancing load does not need a secure source.
		osrv[o] = remaining[i]
		sum -= int64(remaining[i].Weight)
		remaining = append(remaining[:i], remaining[i+1:]...)
	}

	return osrv
}

// selectSRV returns the index of the first record whose running sum of weights is greater than or equal to n, which is
// between 0 and the sum of the weights inclusive in units of 1/weightScale.
func selectSRV(srvs []*net.SRV, n int64) int {
	var running int64

	for i, s := range srvs {
		if running += int64(s.Weight) * weightScale; running >= n {
			return i
		}
	}

	return len(srvs) - 1
}
