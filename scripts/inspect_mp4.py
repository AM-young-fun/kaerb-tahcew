#!/usr/bin/env python
"""Say whether an MP4 actually has frames, without ffprobe.

    python scripts/inspect_mp4.py clip.mp4

Exists because of a real surprise: WeChat's cache keeps an mp4 whose `moov` header is
complete and whose `mdat` is nearly empty, so a player shows the right duration and a
black picture. Counting H.264 start codes tells the difference in a second.
"""
import struct
import sys


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    data = open(sys.argv[1], "rb").read()
    print("file        : %s (%d bytes)" % (sys.argv[1], len(data)))

    fourccs = [c for c in (b"avc1", b"hvc1", b"hev1", b"av01", b"vp09", b"mp4a") if c in data]
    print("codecs      : %s" % (", ".join(c.decode() for c in fourccs) or "none found"))

    i = 0
    while i + 8 <= len(data):
        size = struct.unpack(">I", data[i:i + 4])[0]
        kind = data[i + 4:i + 8]
        if size == 1:  # "extends to end of file"
            size = len(data) - i
        if kind == b"mdat":
            media = data[i + 8:i + size]
            starts = media.count(b"\x00\x00\x01")
            print("media       : %d bytes, %d H.264 start codes" % (len(media), starts))
            if starts < 20:
                print("VERDICT     : looks like a stub - a player will show the duration and a black picture")
            else:
                print("VERDICT     : looks like real video")
            return 0
        if size < 8:
            break
        i += size
    print("VERDICT     : no mdat found, not a playable mp4")
    return 1


if __name__ == "__main__":
    sys.exit(main())
