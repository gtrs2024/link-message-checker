"""Fetch one small file (206 KB) from inside a 1.6 GB archive on Zenodo.

It holds 1,393 labelled Indian text messages in Hindi, Hinglish and English.
It is the best openly licensed set we found, but it is SMS, not email, and
much of the Hindi reads like machine translation. Use it as a rough check only.

Run:  python -m ml.hindi_sms
"""
from __future__ import annotations

import struct
import urllib.request
import zlib

from .download import HEADERS, RAW, tls

URL = "https://zenodo.org/api/records/20480151/files/scamshield_emnlp_artifact_v4_2026-05-31.zip/content"
SIZE = 1_655_956_641
WANTED = "scamshield_emnlp_artifact_v4/data/cleaned_test_1393.csv"


def part(start: int, end: int) -> bytes:
    request = urllib.request.Request(URL, headers={**HEADERS, "Range": f"bytes={start}-{end}"})
    with urllib.request.urlopen(request, timeout=30, context=tls()) as r:
        if r.status != 206:
            raise RuntimeError("the server sent the whole archive; stopping")
        return r.read()


def main() -> None:
    tail = part(SIZE - 66_000, SIZE - 1)                         # the zip's table of contents is at the end
    end = tail.rfind(b"PK\x05\x06")
    length, offset = struct.unpack("<II", tail[end + 12:end + 20])
    index, i = part(offset, offset + length - 1), 0
    while index[i:i + 4] == b"PK\x01\x02":
        method, = struct.unpack("<H", index[i + 10:i + 12])
        packed, _ = struct.unpack("<II", index[i + 20:i + 28])
        name_len, extra, comment = struct.unpack("<HHH", index[i + 28:i + 34])
        local, = struct.unpack("<I", index[i + 42:i + 46])
        if index[i + 46:i + 46 + name_len].decode() == WANTED:
            head = part(local, local + 29)
            n, x = struct.unpack("<HH", head[26:30])
            start = local + 30 + n + x
            body = part(start, start + packed - 1)
            data = zlib.decompress(body, -15) if method == 8 else body
            (RAW / "indian_sms.csv").write_bytes(data)
            print(len(data), "bytes")
            return
        i += 46 + name_len + extra + comment
    raise RuntimeError("file not found in the archive")


if __name__ == "__main__":
    main()
