"""Validate supported PCAP structure and show count, captured bytes, file hash."""
import hashlib
import sys
from pathlib import Path
from backend.pcap import inspect_capture, InvalidCapture
def main():
    if len(sys.argv)<2:
        print("python verify_pcap.py FILE.pcap [FILE.pcap ...]")
        return 2
    failed=False
    for name in sys.argv[1:]:
        p=Path(name)
        try:
            report=inspect_capture(p,128*1024*1024)
            with p.open("rb") as f: digest=hashlib.file_digest(f,"sha256").hexdigest()
            print(f"\nFile: {p}\nPackets: {report['packets']:,}\nPacket bytes: {report['packet_bytes']:,}\nSHA-256: {digest}\nSupported PCAP structure: VALID")
        except (OSError,InvalidCapture) as e:
            failed=True; print(f"{p}: INVALID: {e}")
    return int(failed)
if __name__=="__main__":raise SystemExit(main())
