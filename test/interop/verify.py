# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

"""Decode with Samba what this module encoded.

Reads a JSON object of {name: {"type": type, "data": hex}} from standard input
and writes {name: {"error": message}} or {name: {"data": hex}}, where the data
is Samba's own encoding of what it decoded.
"""

import json
import sys

from samba.dcerpc import claims, krb5pac
from samba.ndr import ndr_pack, ndr_unpack

from generate import pac_buffer

PAC_TYPES = {
    "logon_info": krb5pac.PAC_TYPE_LOGON_INFO,
    "device_info": krb5pac.PAC_TYPE_DEVICE_INFO,
}


def verify(kind, data):
    if kind == "claims_set":
        return ndr_pack(ndr_unpack(claims.CLAIMS_SET_NDR, data))
    if kind == "claims_set_metadata":
        return ndr_pack(ndr_unpack(claims.CLAIMS_SET_METADATA_NDR, data))
    # A PAC with a single buffer directly after its header.
    raw = b"".join(n.to_bytes(size, "little") for n, size in (
        (1, 4), (0, 4), (PAC_TYPES[kind], 4), (len(data), 4), (24, 8))) + data
    pac = ndr_unpack(krb5pac.PAC_DATA, raw)
    return pac_buffer(PAC_TYPES[kind], pac.buffers[0].info)


def main():
    out = {}
    for name, item in json.load(sys.stdin).items():
        try:
            out[name] = {"data": verify(item["type"], bytes.fromhex(item["data"])).hex()}
        except Exception as e:
            out[name] = {"error": str(e)}
    json.dump(out, sys.stdout)


if __name__ == "__main__":
    main()
