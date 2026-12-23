"""Native engine tests against original deterministic packet fixtures."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from tools.generate_capture import HEADER, records, sample_frames, tcp_frame, tls_hello, ROOT

ENGINE=Path(os.environ.get("NETSCOPE_ENGINE",ROOT/"build"/("dpi_engine.exe" if os.name=="nt" else "dpi_engine"))).resolve()
SAMPLE=ROOT/"test_dpi.pcap"

class Native(unittest.TestCase):
    def analyze(self, folder, source, *flags, success=True):
        output=folder/"out.pcap"
        report=folder/"report.json"
        p=subprocess.run([str(ENGINE),str(source),str(output),"--json",str(report),*flags],capture_output=True, timeout=30)
        if success:
            self.assertEqual(p.returncode,0,p.stderr.decode(errors="replace"))
            return output.read_bytes(),json.loads(report.read_text())
        self.assertNotEqual(p.returncode,0)
    def test_unfiltered_order_and_accounting(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)
            for lbs,fps in [(1,1),(2,2),(2,4)]:
                content,r=self.analyze(folder,SAMPLE,"--lbs",str(lbs),"--fps",str(fps))
                self.assertEqual(content,SAMPLE.read_bytes())
                self.assertEqual(r["total_packets"],77)
                self.assertEqual(r["forwarded"],77)
                self.assertEqual(sum(r["workers"]),77)
                self.assertEqual(sum(r["load_balancers"]),77)
                self.assertEqual(sum(r["applications"].values()),77)
                self.assertEqual((r["tcp_packets"],r["udp_packets"]),(73,4))
                for domain,app in [("www.microsoft.com","Microsoft"),("www.netflix.com","Netflix"),("x.com","Twitter/X")]:
                    self.assertEqual(r["domains"][domain],app)
    def test_app_filtered_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            f=Path(tmp)
            frames=sample_frames()
            raw=HEADER+records(frames)
            self.assertEqual(raw,SAMPLE.read_bytes())
            first_record_len=16+len(frames[0])
            expected=raw[:24]+raw[24+first_record_len:]
            for lbs,fps in [(1,1),(2,2),(2,4)]:
                content,r=self.analyze(f,SAMPLE,"--block-app","YouTube","--lbs",str(lbs),"--fps",str(fps))
                self.assertEqual(content,expected)
                self.assertEqual((r["forwarded"],r["dropped"]),(76,1))
    def test_ip_and_domain_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            f=Path(tmp)
            _,r=self.analyze(f,SAMPLE,"--block-ip","192.168.1.50")
            self.assertEqual(r["dropped"],5)
            _,r=self.analyze(f,SAMPLE,"--block-domain","youtube.com")
            self.assertEqual(r["dropped"],1)
            _,r=self.analyze(f,SAMPLE,"--block-app","YouTube","--block-app","Google","--block-app","Facebook","--block-app","Spotify")
            self.assertEqual(r["dropped"],4)
            out,r=self.analyze(f,SAMPLE,"--block-ip","192.168.1.50","--block-ip","192.168.1.23")
            self.assertEqual((r["forwarded"],r["dropped"]),(0,77))
            self.assertEqual(out,HEADER)
    def test_suffix_boundary(self):
        with tempfile.TemporaryDirectory() as tmp:
            f=Path(tmp);source=f/"edge.pcap"
            source.write_bytes(HEADER+records([tcp_frame(0,443,tls_hello("notyoutube.com")),tcp_frame(1,443,tls_hello("a.youtube.com"))]))
            _,r=self.analyze(f,source,"--block-domain","youtube.com")
            self.assertEqual(r["dropped"],1)
            self.assertEqual(r["domains"]["notyoutube.com"],"HTTPS")
            self.assertEqual(r["domains"]["a.youtube.com"],"YouTube")
    def test_malformed(self):
        with tempfile.TemporaryDirectory() as tmp:
            f=Path(tmp);source=f/"bad.pcap"
            for raw in (b"bad",SAMPLE.read_bytes()[:-1],b"\x0a\x0d\x0d\x0a"+SAMPLE.read_bytes()[4:]):
                source.write_bytes(raw);self.analyze(f,source,success=False)
if __name__=="__main__":unittest.main()
