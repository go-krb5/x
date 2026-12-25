// SPDX-FileCopyrightText: 2026 The go-krb5 Authors
//
// SPDX-License-Identifier: Apache-2.0

package dns

// weightScale is how many random numbers there are for each unit of weight. RFC 2782 chooses a number between 0 and the
// sum of the weights inclusive, which selects in proportion to the weights if it need not be an integer. A record of
// weight 0 is then only selected before others by the number 0, which is the "very small chance" the RFC asks for.
const weightScale = 1024
