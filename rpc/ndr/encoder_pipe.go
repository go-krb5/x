// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package ndr

import (
	"fmt"
	"reflect"
)

// C706 §14.3.9 (INFO / FULL): the pipe is one chunk, and an empty one ends it.
func (enc *Encoder) writePipe(v reflect.Value, tag reflect.StructTag) error {
	n := v.Len()
	if err := enc.writeUint32(uint32(n)); err != nil { //nolint:gosec // The element count of the chunk, which is in range.
		return err
	}

	if n == 0 {
		// A zero element count is itself the terminating zero-length chunk;
		// emitting another would leave bytes the decoder never consumes.
		return nil
	}

	for i := 0; i < n; i++ {
		var def []deferedPtr
		if err := enc.fill(v.Index(i), tag, &def); err != nil {
			return fmt.Errorf("could not write element %d of pipe: %v", i, err)
		}

		if len(def) > 0 {
			return fmt.Errorf("could not write element %d of pipe: pointer fields within a pipe element are not supported", i)
		}
	}
	// terminating zero-length chunk.
	return enc.writeUint32(0)
}
