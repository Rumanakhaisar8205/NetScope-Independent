"""Generate deterministic, invented Ethernet/IPv4 TCP and UDP examples.
No real credentials, traffic, network requests, or upstream capture data."""
import argparse
import ipaddress
import struct
from pathlib import Path

HEADER = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
ETHERNET = bytes.fromhex("0200000000020200000000010800")
ROOT = Path(__file__).resolve().parents[1]

def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!"+"H"*(len(data)//2), data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535

def ipv4(src, dst, proto, body, ident):
    head = struct.pack("!BBHHHBBH4s4s", 0x45,0,20+len(body),ident&65535,0x4000,64,proto,0,src,dst)
    return ETHERNET+head[:10]+struct.pack("!H",checksum(head))+head[12:]+body

def tcp_frame(idx, dest_port, payload=b"", source="192.168.1.23", sport=None):
    src = ipaddress.IPv4Address(source).packed
    dst = ipaddress.IPv4Address("198.51.100."+str(1+idx%200)).packed
    sport = sport or 30000+idx
    tcp = struct.pack("!HHIIBBHHH",sport,dest_port,idx*1000,0,0x50,0x18 if payload else 0x02,8192,0,0)
    segment = tcp+payload
    pseudo = src+dst+struct.pack("!BBH",0,6,len(segment))
    segment = segment[:16]+struct.pack("!H",checksum(pseudo+segment))+segment[18:]
    return ipv4(src,dst,6,segment,idx)

def udp_frame(idx, dest_port, payload):
    src = ipaddress.IPv4Address("192.168.1.23").packed
    dst = ipaddress.IPv4Address("203.0.113.53").packed
    seg = struct.pack("!HHHH",40000+idx,dest_port,8+len(payload),0)+payload
    ch = checksum(src+dst+struct.pack("!BBH",0,17,len(seg))+seg)
    seg = seg[:6]+struct.pack("!H",ch or 65535)+seg[8:]
    return ipv4(src,dst,17,seg,idx)

def tls_hello(host):
    name = host.encode("ascii")
    entry = b"\0"+struct.pack("!H",len(name))+name
    sni = struct.pack("!H",len(entry))+entry
    extension = struct.pack("!HH",0,len(sni))+sni
    body = b"\x03\x03"+bytes(range(32))+b"\0"+b"\x00\x02\xc0\x2f"+b"\x01\0"+struct.pack("!H",len(extension))+extension
    handshake = b"\x01"+len(body).to_bytes(3,"big")+body
    return b"\x16\x03\x01"+struct.pack("!H",len(handshake))+handshake

def dns_query(name, ident):
    labels = b"".join(bytes([len(s)])+s.encode("ascii") for s in name.split("."))+b"\0"
    return struct.pack("!HHHHHH",ident,0x0100,1,0,0,0)+labels+struct.pack("!HH",1,1)

def records(frames):
    return b"".join(struct.pack("<IIII",1700000000,i*1000,len(f),len(f))+f for i,f in enumerate(frames))

def sample_frames():
    # Explicit fixture design: 16 TLS hostnames, 39 generic HTTPS, 16 unknown TCP,
    # 2 HTTP requests and 4 DNS queries. 5 unknown TCP packets use the blocked IP.
    hosts = ["www.youtube.com","mail.google.com","www.facebook.com","www.instagram.com","x.com","www.netflix.com","www.amazon.com","www.microsoft.com","www.apple.com","web.telegram.org","www.tiktok.com","open.spotify.com","zoom.us","discord.com","github.com","www.cloudflare.com"]
    frames = [tcp_frame(i,443,tls_hello(host)) for i,host in enumerate(hosts)]
    for i in range(39):
        frames.append(tcp_frame(len(frames),443))
    for i in range(16):
        frames.append(tcp_frame(len(frames),9000,source="192.168.1.50" if i<5 else "192.168.1.23"))
    for name in ["example.test","docs.example.test"]:
        frames.append(tcp_frame(len(frames),80,f"GET /status HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode()))
    for name in ["lab.example.test","api.example.test","status.example.test","router.example.test"]:
        frames.append(udp_frame(len(frames),53,dns_query(name,len(frames))))
    assert len(frames)==77
    return frames

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT/"test_dpi.pcap")
    parser.add_argument("--repeat", type=int, default=1)
    a=parser.parse_args()
    if not 1<=a.repeat<=10000: parser.error("repeat must be 1–10000")
    a.output.parent.mkdir(parents=True,exist_ok=True)
    block=records(sample_frames())
    with a.output.open("wb") as out:
        out.write(HEADER)
        for _ in range(a.repeat):out.write(block)
    print(f"Generated {77*a.repeat:,} synthetic records: {a.output} ({a.output.stat().st_size:,} bytes)")
if __name__=="__main__": main()
