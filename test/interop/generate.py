# SPDX-FileCopyrightText: 2026 The go-krb5 Authors
#
# SPDX-License-Identifier: Apache-2.0

"""Generate interoperability fixtures with Samba, OpenSSL and MIT krb5.

Each fixture records what an independent implementation produces for known
values, so that this module is tested against a real peer rather than only
against itself. Every value is fixed, so a run with the same versions of the
peers reproduces the same files. The fixtures are written as JSON files below
the directory given as the only argument.
"""

import ctypes
import ctypes.util
import hashlib
import json
import os
import random
import re
import subprocess
import sys
import tempfile

import samba
from samba import compression
from samba.dcerpc import claims, krb5pac, lsa, netlogon, samr, security
from samba.ndr import ndr_pack

NEVER = 0x7FFFFFFFFFFFFFFF


def write(out, name, peer, data):
    path = os.path.join(out, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump({"generator": "test/interop", "peer": peer, **data}, f, indent=1)
        f.write("\n")


# Claims, MS-ADTS 2.2.18.

CLAIM_VALUES = {
    claims.CLAIM_TYPE_INT64: claims.CLAIM_INT64,
    claims.CLAIM_TYPE_UINT64: claims.CLAIM_UINT64,
    claims.CLAIM_TYPE_STRING: claims.CLAIM_STRING,
    claims.CLAIM_TYPE_BOOLEAN: claims.CLAIM_UINT64,
}


def claims_set(arrays):
    ndr = []
    for source, entries in arrays:
        es = []
        for name, kind, values in entries:
            v = CLAIM_VALUES[kind]()
            v.values = values
            v.value_count = len(values)
            e = claims.CLAIM_ENTRY()
            e.id = name
            e.type = kind
            e.values = v
            es.append(e)
        a = claims.CLAIMS_ARRAY()
        a.claims_source_type = source
        a.claim_entries = es
        a.claims_count = len(es)
        ndr.append(a)
    s = claims.CLAIMS_SET()
    s.claims_arrays = ndr
    s.claims_array_count = len(ndr)
    ctr = claims.CLAIMS_SET_CTR()
    ctr.claims = s
    top = claims.CLAIMS_SET_NDR()
    top.claims = ctr
    return top


def claims_metadata(top, fmt):
    # Samba encodes, compresses and measures the claims set while packing the metadata.
    m = claims.CLAIMS_SET_METADATA()
    m.claims_set = top
    m.compression_format = fmt
    ctr = claims.CLAIMS_SET_METADATA_CTR()
    ctr.metadata = m
    ndr = claims.CLAIMS_SET_METADATA_NDR()
    ndr.claims = ctr
    return ndr_pack(ndr)


def claims_fixtures():
    i64, u64, string, boolean = (
        claims.CLAIM_TYPE_INT64, claims.CLAIM_TYPE_UINT64, claims.CLAIM_TYPE_STRING, claims.CLAIM_TYPE_BOOLEAN)
    ad, cert = claims.CLAIMS_SOURCE_TYPE_AD, claims.CLAIMS_SOURCE_TYPE_CERTIFICATE
    cases = {
        "Int64Limits": [(ad, [("i", i64, [-(2**63), -1, 0, 1, 2**63 - 1])])],
        "UInt64Limits": [(ad, [("odd", u64, [0, 2**64 - 1])])],
        "Strings": [(ad, [("ad://ext/s:1", string, ["", "a", "ab", "abc", "caf\u00e9", "\U0001F511 key"])])],
        "Booleans": [(ad, [("flag", boolean, [1, 0, 1])])],
        "EveryType": [(ad, [("i", i64, [-7]), ("uu", u64, [7]), ("sss", string, ["x", "yz"]), ("bbbb", boolean, [1])])],
        "TwoSources": [(ad, [("a", string, ["one"])]), (cert, [("b", u64, [2]), ("c", i64, [3, 4])])],
        "ManyValues": [(ad, [("ad://ext/member:88d5de9f6b4af985", string, ["value %d" % i for i in range(300)])])],
    }
    out = []
    for name, arrays in cases.items():
        top = claims_set(arrays)
        out.append({
            "name": name,
            "arrays": [
                {"source": source, "entries": [
                    # 64-bit values are written as strings as JSON readers may not hold them exactly.
                    {"id": i, "type": t, "values": [str(v) for v in vs]} for i, t, vs in entries]}
                for source, entries in arrays],
            "set": ndr_pack(top).hex(),
            "metadata": {
                "none": claims_metadata(top, claims.CLAIMS_COMPRESSION_FORMAT_NONE).hex(),
                "xpress_huff": claims_metadata(top, claims.CLAIMS_COMPRESSION_FORMAT_XPRESS_HUFF).hex(),
            },
        })
    return out


# PAC buffers, MS-PAC 2.5 and 2.12.

def pac_buffer(kind, info):
    """Return the encoding of one PAC buffer, which carries its own type serialization headers."""
    b = krb5pac.PAC_BUFFER()
    b.type = kind
    b.info = info
    pac = krb5pac.PAC_DATA()
    pac.num_buffers = 1
    pac.version = 0
    pac.buffers = [b]
    raw = ndr_pack(pac)
    size = int.from_bytes(raw[12:16], "little")
    offset = int.from_bytes(raw[16:24], "little")
    return raw[offset:offset + size]


def set_string(parent, field, value):
    s = getattr(parent, field)
    s.string = value
    setattr(parent, field, s)


def rids(values):
    out = samr.RidWithAttributeArray()
    out.count = len(values)
    out.rids = [rid(r, a) for r, a in values]
    return out


def rid(r, attributes):
    g = samr.RidWithAttribute()
    g.rid = r
    g.attributes = attributes
    return g


def sid_attr(sid, attributes):
    s = netlogon.netr_SidAttr()
    s.sid = security.dom_sid(sid)
    s.attributes = attributes
    return s


def logon_info(full):
    info = krb5pac.PAC_LOGON_INFO()
    base = info.info3.base
    base.logon_time = 116444736000000000
    base.logoff_time = NEVER
    base.kickoff_time = NEVER
    base.last_password_change = 128166372016382155
    base.allow_password_change = 0
    base.force_password_change = NEVER
    set_string(base, "account_name", "testuser1")
    for f in ("full_name", "logon_script", "profile_path", "home_directory", "home_drive"):
        set_string(base, f, "")
    base.logon_count = 216
    base.bad_password_count = 1
    base.rid = 1105
    base.primary_gid = 513
    base.groups = rids([(513, 7), (1108, 7), (1109, 0x20000007)])
    base.user_flags = 0x20
    set_string(base, "logon_server", "ADDC")
    set_string(base, "logon_domain", "TEST")
    base.domain_sid = security.dom_sid("S-1-5-21-3167651404-3865080224-2280184895")
    base.acct_flags = 0x210
    info.info3.base = base
    if full:
        set_string(base, "full_name", "Test1 \u00dcser1")
        info.info3.sidcount = 2
        info.info3.sids = [sid_attr("S-1-18-1", 7), sid_attr("S-1-5-21-1-2-3-4", 0x20000007)]
        info.resource_groups.domain_sid = security.dom_sid("S-1-5-21-1284090614-1146820360-2580613344")
        info.resource_groups.groups = rids([(1107, 0x20000007)])
        base.user_flags = 0x220
    ctr = krb5pac.PAC_LOGON_INFO_CTR()
    ctr.info = info
    return pac_buffer(krb5pac.PAC_TYPE_LOGON_INFO, ctr)


def device_info():
    d = krb5pac.PAC_DEVICE_INFO()
    d.rid = 1200
    d.primary_gid = 515
    d.domain_sid = security.dom_sid("S-1-5-21-1-2-3")
    d.groups = rids([(515, 7)])
    d.sid_count = 1
    d.sids = [sid_attr("S-1-18-1", 7)]
    g = krb5pac.PAC_DOMAIN_GROUP_MEMBERSHIP()
    g.domain_sid = security.dom_sid("S-1-5-21-4-5-6")
    g.groups = rids([(1300, 7), (1301, 7)])
    h = krb5pac.PAC_DOMAIN_GROUP_MEMBERSHIP()
    h.domain_sid = security.dom_sid("S-1-5-21-7-8-9-10-11")
    h.groups = rids([(1302, 0x20000007)])
    d.domain_group_count = 2
    d.domain_groups = [g, h]
    ctr = krb5pac.PAC_DEVICE_INFO_CTR()
    ctr.info = d
    return pac_buffer(krb5pac.PAC_TYPE_DEVICE_INFO, ctr)


def sids():
    return [{"name": name, "string": s, "packet": ndr_pack(security.dom_sid(s)).hex()} for name, s in (
        ("Null", "S-1-0-0"),
        ("World", "S-1-1-0"),
        ("LocalSystem", "S-1-5-18"),
        ("Administrators", "S-1-5-32-544"),
        ("HighIntegrity", "S-1-16-12288"),
        ("LargeSubAuthorities", "S-1-5-21-0-4294967295-2147483648-500"),
        ("LargestDecimalAuthority", "S-1-4294967295-1"),
        ("FifteenSubAuthorities", "S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15"),
    )]


def filetimes():
    return [{"name": name, "nttime": str(nt), "unix": samba.nttime2unix(nt)} for name, nt in (
        ("FirstTick", 1),
        ("SecondBeforeUnixEpoch", 116444735990000000),
        ("UnixEpoch", 116444736000000000),
        ("SecondAfterUnixEpoch", 116444736010000000),
        ("Year2007", 128166372010000000),
        ("Above32Bits", 159394408960000000),
        ("Year2300", 220582656000000000),
    )]


# XPRESS LZ77+Huffman and Plain LZ77, MS-XCA 2.1 to 2.4.

def xpress():
    rng = random.Random(1)
    words = ["kerberos", "ticket", "claims", "realm", "\u00fcser", "x", "0123456789"]
    text = " ".join(rng.choice(words) for _ in range(40000)).encode()
    cases = {
        "OneOctet": b"a",
        "TwoOctets": b"ab",
        "RepeatedOctet": b"a" * 100,
        "EveryOctet": bytes(range(256)),
        "UTF16Text": "The quick brown fox jumps over the lazy dog. ".encode("utf-16le") * 20,
        "Random": rng.randbytes(3000),
        "TextOneBelowBlock": text[:65535],
        "TextOfOneBlock": text[:65536],
        "TextOneAboveBlock": text[:65537],
        "TextOfSeveralBlocks": text[:200001],
        "MatchAcrossBlocks": b"ab" + b"c" * 70000 + b"de",
        "Longest16BitLength": b"z" * 65539,
        "Length32Bits": b"z" * 300000,
        "FarMatches": rng.randbytes(500) + bytes(60000) + b"tail",
    }
    # A match to the far end of the 64 KiB window.
    block = rng.randbytes(64)
    cases["DistantMatch"] = block + (b"\x00\x01" * 32700) + block
    out = []
    for name, data in cases.items():
        comp = compression.huffman_compress(data)
        assert compression.huffman_decompress(comp, len(data)) == data
        plain = compression.plain_compress(data)
        assert compression.plain_decompress(plain, len(data)) == data
        out.append({"name": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                    "huffman": comp.hex(), "lz77": plain.hex()})
    return out


# AES-CTS, RFC 3962 section 5, with OpenSSL's CBC-CS3 mode.

class Param(ctypes.Structure):
    _fields_ = [("key", ctypes.c_char_p), ("data_type", ctypes.c_uint), ("data", ctypes.c_void_p),
                ("data_size", ctypes.c_size_t), ("return_size", ctypes.c_size_t)]


def openssl_cts(lib, key, iv, plaintext):
    mode = ctypes.create_string_buffer(b"CS3")
    params = (Param * 2)(Param(b"cts_mode", 4, ctypes.cast(mode, ctypes.c_void_p), 3, 0), Param())
    cipher = ctypes.c_void_p(lib.EVP_CIPHER_fetch(None, b"AES-%d-CBC-CTS" % (len(key) * 8), None))
    ctx = ctypes.c_void_p(lib.EVP_CIPHER_CTX_new())
    out = ctypes.create_string_buffer(len(plaintext) + 32)
    n = ctypes.c_int()
    if lib.EVP_EncryptInit_ex2(ctx, cipher, key, iv, params) != 1:
        raise RuntimeError("EVP_EncryptInit_ex2 failed")
    if lib.EVP_EncryptUpdate(ctx, out, ctypes.byref(n), plaintext, len(plaintext)) != 1:
        raise RuntimeError("EVP_EncryptUpdate failed")
    lib.EVP_CIPHER_CTX_free(ctx)
    lib.EVP_CIPHER_free(cipher)
    return out.raw[:n.value]


def aescts():
    lib = ctypes.CDLL(ctypes.util.find_library("crypto"))
    lib.EVP_CIPHER_fetch.restype = ctypes.c_void_p
    lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
    rng = random.Random(2)
    out = []
    for bits in (128, 256):
        for n in [*range(16, 82), 1024, 1031]:
            key, iv, pt = rng.randbytes(bits // 8), rng.randbytes(16), rng.randbytes(n)
            out.append({"name": "AES%dLength%d" % (bits, n), "key": key.hex(), "iv": iv.hex(), "plaintext": pt.hex(),
                        "ciphertext": openssl_cts(lib, key, iv, pt).hex()})
    return out


# DER primitives, X.690, with OpenSSL's ASN.1 generator.

def der():
    cases = [
        *(("Integer" + ("Minus%d" % -v if v < 0 else str(v)), "integer", str(v), "INTEGER:%d" % v) for v in (
            0, 1, 127, 128, 255, 256, 32767, 32768, 2147483647, 2147483648, 4294967295, 2**63 - 1,
            -1, -127, -128, -129, -32768, -32769, -2147483648, -(2**63))),
        ("GeneralString", "generalstring", "krbtgt", "GENERALSTRING:krbtgt"),
        *(("GeneralStringLength%d" % n, "generalstring", "a" * n, "GENERALSTRING:" + "a" * n)
          for n in (0, 127, 128, 256, 65536)),
        ("UTF8String", "utf8string", "caf\u00e9", "FORMAT:UTF8,UTF8String:caf\u00e9"),
        ("IA5String", "ia5string", "user@example.com", "IA5STRING:user@example.com"),
        *(("GeneralizedTime" + v[:4], "generalizedtime", v, "GENERALIZEDTIME:" + v)
          for v in ("19700101000000Z", "20380119031408Z", "99991231235959Z")),
        ("OctetString", "octetstring", "00ff10", "FORMAT:HEX,OCTETSTRING:00ff10"),
        ("BitString", "bitstring", "fedcba98", "FORMAT:HEX,BITSTRING:fedcba98"),
        ("BooleanTrue", "boolean", "true", "BOOLEAN:TRUE"),
        ("BooleanFalse", "boolean", "false", "BOOLEAN:FALSE"),
        ("Enumerated", "enumerated", "10", "ENUMERATED:10"),
        ("ObjectIdentifier", "oid", "1.2.840.113554.1.2.2", "OID:1.2.840.113554.1.2.2"),
        ("ObjectIdentifierLargeArc", "oid", "2.999.4294967295", "OID:2.999.4294967295"),
        ("ExplicitTag", "explicit", "5", "EXPLICIT:0,INTEGER:5"),
        ("ApplicationTag30", "explicit application 30", "5", "EXPLICIT:30A,INTEGER:5"),
        ("ApplicationTag31", "explicit application 31", "5", "EXPLICIT:31A,INTEGER:5"),
        ("ImplicitTag", "implicit", "5", "IMPLICIT:1,INTEGER:5"),
    ]
    out = []
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "out.der")
        for name, kind, value, spec in cases:
            conf = os.path.join(d, "gen.cnf")
            with open(conf, "w") as f:
                f.write("asn1 = %s\n" % spec)
            subprocess.run(["openssl", "asn1parse", "-genconf", conf, "-noout", "-out", path], check=True)
            with open(path, "rb") as f:
                b = f.read()
            if len(b) > 1024:
                out.append({"name": name, "type": kind, "value": value[0], "repeat": len(value),
                            "sha256": hashlib.sha256(b).hexdigest()})
            else:
                out.append({"name": name, "type": kind, "value": value, "der": b.hex()})
    return out


def mit():
    out = {}
    with open(os.environ["KRB5_REFERENCE"]) as f:
        for line in f:
            m = re.match(r"encode_krb5_(.+?): ((?:[0-9A-F]{2} ?)+)$", line.strip())
            if m:
                out[m[1]] = bytes.fromhex(m[2]).hex()
    return out


def main():
    out = sys.argv[1]
    smb = "Samba " + samba.version
    ssl = subprocess.run(["openssl", "version"], capture_output=True, text=True, check=True).stdout.strip()
    write(out, "mstypes/samba.json", smb, {
        "claims": claims_fixtures(),
        "logon_info": logon_info(False).hex(),
        "logon_info_full": logon_info(True).hex(),
        "device_info": device_info().hex(),
        "sids": sids(),
        "file_times": filetimes(),
    })
    write(out, "xpress/samba.json", smb, {"cases": xpress()})
    write(out, "aescts/openssl.json", ssl, {"cases": aescts()})
    write(out, "asn1/openssl.json", ssl, {"cases": der()})
    write(out, "asn1/mit.json", "MIT krb5 " + os.environ["KRB5_VERSION"], {"encodings": mit()})


if __name__ == "__main__":
    main()
