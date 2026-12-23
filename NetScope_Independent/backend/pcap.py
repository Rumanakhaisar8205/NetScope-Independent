"""Strict preflight for the subset accepted by the existing IPv4 DPI engine."""
import struct
from pathlib import Path

class InvalidCapture(ValueError):
    pass

def inspect_capture(path: Path, max_bytes: int, max_records: int = 1_000_000):
    size = path.stat().st_size
    if size < 24 or size > max_bytes:
        raise InvalidCapture("Capture size is outside the allowed range.")
    packets = payload_bytes = 0
    with path.open("rb") as stream:
        header = stream.read(24)
        if header[:4] != b"\xd4\xc3\xb2\xa1":
            raise InvalidCapture("Use classic little-endian PCAP (not PCAPNG).")
        _, major, minor, _, _, snaplen, linktype = struct.unpack("<IHHIIII", header)
        if (major, minor) != (2, 4) or linktype != 1 or not 1 <= snaplen <= 262144:
            raise InvalidCapture("Only classic Ethernet PCAP v2.4 is supported.")
        while True:
            record = stream.read(16)
            if not record:
                break
            if len(record) != 16:
                raise InvalidCapture("Truncated packet header.")
            _, fraction, incl, original = struct.unpack("<IIII", record)
            if fraction >= 1_000_000 or not 34 <= incl <= min(snaplen, original, 65549):
                raise InvalidCapture("Invalid timestamp or captured length.")
            frame = stream.read(incl)
            if len(frame) != incl:
                raise InvalidCapture("Truncated packet bytes.")
            if frame[12:14] != b"\x08\x00" or frame[14] >> 4 != 4:
                raise InvalidCapture("Only untagged Ethernet IPv4 packets are supported.")
            ihl = (frame[14] & 15) * 4
            total = int.from_bytes(frame[16:18], "big")
            flags = int.from_bytes(frame[20:22], "big")
            if ihl < 20 or total < ihl or 14 + total > incl or flags & 0x3FFF:
                raise InvalidCapture("Truncated, fragmented or malformed IPv4 packet.")
            start, remaining = 14 + ihl, total - ihl
            protocol = frame[23]
            if protocol == 6:
                if remaining < 20:
                    raise InvalidCapture("Truncated TCP header.")
                offset = (frame[start + 12] >> 4) * 4
                if not 20 <= offset <= remaining:
                    raise InvalidCapture("Invalid TCP header size.")
            elif protocol == 17:
                if remaining < 8:
                    raise InvalidCapture("Truncated UDP header.")
                length = int.from_bytes(frame[start+4:start+6], "big")
                if not 8 <= length <= remaining:
                    raise InvalidCapture("Invalid UDP length.")
            else:
                raise InvalidCapture("Only TCP and UDP packets are supported.")
            packets += 1
            payload_bytes += incl
            if packets > max_records:
                raise InvalidCapture("Too many packet records.")
    return {"packets": packets, "packet_bytes": payload_bytes, "file_bytes": size}
