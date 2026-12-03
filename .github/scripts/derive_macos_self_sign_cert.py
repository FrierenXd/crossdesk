#!/usr/bin/env python3
"""Deterministically derive a fixed RSA-2048 self-signed macOS code signing certificate
from CROSSDESK_UPDATE_PRIVATE_KEY so ad-hoc/unsigned macOS builds keep a stable
Designated Requirement across updates (preserving macOS TCC permissions).
"""

import argparse
import base64
import hashlib
import hmac
import os
import sys
from pathlib import Path


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def _der_int(v: int) -> bytes:
    if v == 0:
        return _tlv(0x02, b"\x00")
    b = v.to_bytes((v.bit_length() + 7) // 8, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return _tlv(0x02, b)


def _der_seq(*items: bytes) -> bytes:
    return _tlv(0x30, b"".join(items))


def _der_set(*items: bytes) -> bytes:
    return _tlv(0x31, b"".join(items))


def _der_octets(b: bytes) -> bytes:
    return _tlv(0x04, b)


def _der_bitstr(b: bytes, unused: int = 0) -> bytes:
    return _tlv(0x03, bytes([unused]) + b)


def _der_oid(oid: str) -> bytes:
    parts = [int(x) for x in oid.split(".")]
    out = bytearray([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        if p == 0:
            out.append(0)
            continue
        chunks = []
        while p:
            chunks.append(p & 0x7F)
            p >>= 7
        for c in reversed(chunks[1:]):
            out.append(c | 0x80)
        out.append(chunks[0])
    return _tlv(0x06, bytes(out))


def _der_utf8(s: str) -> bytes:
    return _tlv(0x0C, s.encode("utf-8"))


def _der_utctime(s: str) -> bytes:
    return _tlv(0x17, s.encode("ascii"))


def _der_bool(v: bool) -> bytes:
    return _tlv(0x01, b"\xff" if v else b"\x00")


def _der_null() -> bytes:
    return b"\x05\x00"


def _der_ctx(num: int, body: bytes, constructed: bool = True) -> bytes:
    tag = (0xA0 if constructed else 0x80) | num
    return _tlv(tag, body)


def _pem(label: str, der: bytes) -> str:
    b64 = base64.encodebytes(der).decode("ascii").replace("\n", "")
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"


SMALL_PRIMES = [
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73,
    79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157,
    163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233, 239,
    241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307, 311, 313, 317, 331,
    337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419, 421,
    431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 509,
]


def _is_probable_prime(n: int) -> bool:
    if n < 2:
        return False
    for p in SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False
    d = n - 1
    r = 0
    while (d & 1) == 0:
        d >>= 1
        r += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53):
        if a >= n:
            continue
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _drbg_bytes(seed: bytes, label: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(hmac.new(seed, label + counter.to_bytes(4, "big"), hashlib.sha256).digest())
        counter += 1
    return bytes(out[:length])


def _derive_prime(seed: bytes, label: bytes, bits: int = 1024, e: int = 65537) -> int:
    raw = _drbg_bytes(seed, label, bits // 8)
    n = int.from_bytes(raw, "big")
    # Ensure top two bits set so p*q is strictly 2048 bits, and odd.
    n |= (1 << (bits - 1)) | (1 << (bits - 2)) | 1
    while True:
        if (n - 1) % e != 0 and _is_probable_prime(n):
            return n
        n += 2


def _rsa_pkcs1_v15_sha256_sign(tbs: bytes, n: int, d: int) -> bytes:
    digest = hashlib.sha256(tbs).digest()
    # DigestInfo for SHA-256 (RFC 8017)
    digest_info = bytes.fromhex("3031300d060960864801650304020105000420") + digest
    k = (n.bit_length() + 7) // 8
    ps_len = k - len(digest_info) - 3
    em = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + digest_info
    sig_int = pow(int.from_bytes(em, "big"), d, n)
    return sig_int.to_bytes(k, "big")


def build_deterministic_cert_and_key(seed_material: bytes, cn: str = "CrossDesk Self-Signed"):
    seed = hashlib.sha256(b"crossdesk-macos-self-sign-v1\x00" + seed_material.strip()).digest()
    e = 65537
    p = _derive_prime(seed, b"rsa-p", 1024, e)
    q = _derive_prime(seed, b"rsa-q", 1024, e)
    if p < q:
        p, q = q, p
    n = p * q
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)
    dp = d % (p - 1)
    dq = d % (q - 1)
    qi = pow(q, -1, p)

    # PKCS#1 RSAPrivateKey DER
    priv_der = _der_seq(
        _der_int(0),
        _der_int(n),
        _der_int(e),
        _der_int(d),
        _der_int(p),
        _der_int(q),
        _der_int(dp),
        _der_int(dq),
        _der_int(qi),
    )

    # SubjectPublicKeyInfo
    rsa_pub_der = _der_seq(_der_int(n), _der_int(e))
    rsa_alg = _der_seq(_der_oid("1.2.840.113549.1.1.1"), _der_null())
    spki = _der_seq(rsa_alg, _der_bitstr(rsa_pub_der))
    ski = hashlib.sha1(rsa_pub_der).digest()

    # Name: CN=<cn>, O=CrossDesk
    name = _der_seq(
        _der_set(_der_seq(_der_oid("2.5.4.10"), _der_utf8("CrossDesk"))),
        _der_set(_der_seq(_der_oid("2.5.4.3"), _der_utf8(cn))),
    )
    validity = _der_seq(_der_utctime("260101000000Z"), _der_utctime("360101000000Z"))
    sig_alg = _der_seq(_der_oid("1.2.840.113549.1.1.11"), _der_null())

    # Extensions: BasicConstraints(CA:FALSE), KeyUsage(digitalSignature), EKU(codeSigning), SKI
    ext_bc = _der_seq(_der_oid("2.5.29.19"), _der_bool(True), _der_octets(_der_seq()))
    ext_ku = _der_seq(_der_oid("2.5.29.15"), _der_bool(True), _der_octets(_der_bitstr(b"\x80", unused=7)))
    ext_eku = _der_seq(
        _der_oid("2.5.29.37"),
        _der_bool(True),
        _der_octets(_der_seq(_der_oid("1.3.6.1.5.5.7.3.3"))),
    )
    ext_ski = _der_seq(_der_oid("2.5.29.14"), _der_octets(_der_octets(ski)))
    extensions = _der_ctx(3, _der_seq(ext_bc, ext_ku, ext_eku, ext_ski))

    # Serial number derived deterministically (positive 127-bit integer)
    serial_int = int.from_bytes(_drbg_bytes(seed, b"serial", 16), "big") & ((1 << 127) - 1)
    if serial_int == 0:
        serial_int = 1

    tbs = _der_seq(
        _der_ctx(0, _der_int(2)),  # v3
        _der_int(serial_int),
        sig_alg,
        name,
        validity,
        name,
        spki,
        extensions,
    )
    sig = _rsa_pkcs1_v15_sha256_sign(tbs, n, d)
    cert_der = _der_seq(tbs, sig_alg, _der_bitstr(sig))

    return _pem("RSA PRIVATE KEY", priv_der), _pem("CERTIFICATE", cert_der), hashlib.sha1(cert_der).hexdigest().upper()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cert-out", type=Path, required=True)
    parser.add_argument("--key-out", type=Path, required=True)
    parser.add_argument("--cn", default="CrossDesk Self-Signed")
    parser.add_argument("--seed-env", default="CROSSDESK_UPDATE_PRIVATE_KEY")
    args = parser.parse_args()

    seed_str = os.environ.get(args.seed_env, "").strip()
    if not seed_str:
        print(f"Environment variable {args.seed_env} is empty.", file=sys.stderr)
        sys.exit(1)

    key_pem, cert_pem, sha1 = build_deterministic_cert_and_key(seed_str.encode("utf-8"), cn=args.cn)
    args.key_out.write_text(key_pem, encoding="utf-8")
    os.chmod(args.key_out, 0o600)
    args.cert_out.write_text(cert_pem, encoding="utf-8")
    print(sha1)


if __name__ == "__main__":
    main()
