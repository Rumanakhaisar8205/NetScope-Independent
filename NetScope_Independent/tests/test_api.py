import tempfile
from pathlib import Path
import unittest
from fastapi.testclient import TestClient
from backend import main
from backend.pcap import inspect_capture

class API(unittest.TestCase):
    def test_api_native_integration(self):
        self.assertTrue(main.ENGINE.is_file(),str(main.ENGINE))
        original_data, original_upload=main.DATA,main.ALLOW_UPLOAD
        try:
            with tempfile.TemporaryDirectory() as tmp:
                main.DATA=Path(tmp);main.ALLOW_UPLOAD=False
                with TestClient(main.app) as c:
                    a={"X-Session":"a"*64};b={"X-Session":"b"*64}
                    self.assertTrue(c.get("/api/health").json()["ready"])
                    self.assertEqual(c.get("/").status_code,200)
                    self.assertEqual(c.post("/api/analyze/sample",json={}).status_code,401)
                    resp=c.post("/api/analyze/sample",headers=a,json={"block_apps":["YouTube"],"lbs":2,"fps":2})
                    self.assertEqual(resp.status_code,200,resp.text)
                    job=resp.json();r=job["report"];ident=job["id"]
                    self.assertEqual((r["total_packets"],r["forwarded"],r["dropped"]),(77,76,1))
                    out=c.get(f"/api/jobs/{ident}/pcap",headers=a)
                    self.assertEqual(out.status_code,200)
                    path=Path(tmp)/"test.pcap";path.write_bytes(out.content)
                    self.assertEqual(inspect_capture(path,main.MAX_BYTES)["packets"],76)
                    self.assertEqual(c.get(f"/api/jobs/{ident}/json",headers=a).json(),r)
                    raw=main.SAMPLE.read_bytes();first=int.from_bytes(raw[32:36],"little")+16
                    self.assertEqual(out.content,raw[:24]+raw[24+first:])
                    self.assertEqual(len(c.get("/api/history",headers=a).json()),1)
                    self.assertEqual(c.get("/api/history",headers=b).json(),[])
                    self.assertEqual(c.get(f"/api/jobs/{ident}/pcap",headers=b).status_code,404)
                    self.assertEqual(c.post("/api/analyze/upload",headers=a,files={"file":("a.pcap",raw)}).status_code,403)
                    self.assertEqual(c.post("/api/analyze/sample",headers=a,json={"lbs":2,"fps":4}).status_code,400)
                    self.assertEqual(c.post("/api/analyze/sample",headers=a,json={"block_ips":["bad"]}).status_code,400)
                    main.ALLOW_UPLOAD=True
                    self.assertEqual(c.post("/api/analyze/upload",headers=a,files={"file":("bad.pcap",b"bad")}).status_code,400)
                    ok=c.post("/api/analyze/upload",headers=a,files={"file":("example.pcap",raw)},data={"options":'{"lbs":1,"fps":1}'})
                    self.assertEqual(ok.status_code,200,ok.text)
                    self.assertEqual(ok.json()["report"]["forwarded"],77)
        finally:
            main.DATA=original_data;main.ALLOW_UPLOAD=original_upload
if __name__=="__main__":unittest.main()
