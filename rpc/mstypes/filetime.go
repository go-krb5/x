// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package mstypes

import (
	"time"
)

/*
FILETIME is a windows data structure.
Ref: https://msdn.microsoft.com/en-us/library/windows/desktop/ms724284%28v=vs.85%29.aspx
It contains two parts that are 32bit integers:
	dwLowDateTime
	dwHighDateTime
We need to combine these two into one 64bit integer.
This gives the number of 100 nano second period from January 1, 1601, Coordinated Universal Time (UTC).
*/

// FileTime implements the Microsoft FILETIME type https://msdn.microsoft.com/en-us/library/cc230324.aspx
type FileTime struct {
	LowDateTime  uint32
	HighDateTime uint32
}

// Time return a golang Time type from the FileTime.
//
// MS-DTYP §2.3.3 (INFO / FULL): the value counts intervals of 100 nanoseconds from 1601 in UTC.
func (ft FileTime) Time() time.Time {
	// Seconds and nanoseconds are converted separately, as nanoseconds since the Unix epoch overflow an int64 after 2262.
	p := uint64(ft.HighDateTime)<<32 | uint64(ft.LowDateTime)
	return time.Unix(int64(p/periodsPerSecond)-unixEpochDiffSeconds, int64(p%periodsPerSecond)*100).UTC() //nolint:gosec // The value is known to be in range or is truncated on purpose.
}

// MSEpoch returns the FileTime as a Microsoft epoch, the number of 100 nano second periods elapsed from January 1, 1601 UTC.
func (ft FileTime) MSEpoch() int64 {
	return (int64(ft.HighDateTime) << 32) + int64(ft.LowDateTime)
}

// Unix returns the FileTime as a Unix time, the number of seconds elapsed since January 1, 1970 UTC. A fraction of a
// second is rounded down, as it is by Time.
func (ft FileTime) Unix() int64 {
	return ft.Time().Unix()
}

// GetFileTime returns a FileTime type from the provided Golang Time type.
//
// MS-DTYP §2.3.3 (INFO / PARTIAL): a time before 1601, which the structure can't hold, isn't refused and gives a time
// far in the future.
// ASVS v5.0.0-2.2.1 (L1 / PARTIAL): a time before 1601, which the structure can't hold, isn't refused and gives a time
// far in the future.
func GetFileTime(t time.Time) FileTime {
	// Nanoseconds since the Unix epoch are not used, as they are undefined outside the years 1678 to 2262.
	fp := (t.Unix()+unixEpochDiffSeconds)*periodsPerSecond + int64(t.Nanosecond()/100)
	hd := fp >> 32
	ld := fp - (hd << 32)

	return FileTime{
		LowDateTime:  uint32(ld), //nolint:gosec // The value is known to be in range or is truncated on purpose.
		HighDateTime: uint32(hd), //nolint:gosec // The value is known to be in range or is truncated on purpose.
	}
}
