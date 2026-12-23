"""Repeat the synthetic fixture, run the native engine, verify byte/order identity,
record median elapsed time for 1/4/8 workers, and export dashboard data.
Run from root: python -m tools.benchmark --repeat 10000 --trials 3"""
import argparse
import hashlib
import json
import os
import platform
import statistics
import subprocess
import tempfile
from pathlib import Path
from tools.generate_capture import ROOT, HEADER, records, sample_frames

def digest(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repeat",type=int,default=10000)
    p.add_argument("--trials",type=int,default=3)
    p.add_argument("--engine",type=Path,default=ROOT/"build"/("dpi_engine.exe" if os.name=="nt" else "dpi_engine"))
    a=p.parse_args()
    if not 1<=a.repeat<=10000 or not 1<=a.trials<=10:p.error("invalid repeat/trials")
    engine=a.engine.resolve()
    rows=[]
    with tempfile.TemporaryDirectory() as t:
        folder=Path(t);source=folder/"stress.pcap";result=folder/"result.pcap";report=folder/"report.json"
        block=records(sample_frames())
        with source.open("wb") as f:
            f.write(HEADER)
            for _ in range(a.repeat):f.write(block)
        expected=digest(source)
        for lbs,fps in [(1,1),(2,2),(2,4)]:
            times=[]
            for i in range(a.trials):
                subprocess.run([str(engine),str(source),str(result),"--json",str(report),"--lbs",str(lbs),"--fps",str(fps)],check=True,timeout=180)
                r=json.loads(report.read_text())
                assert (r["total_packets"],r["forwarded"],r["dropped"])==(77*a.repeat,77*a.repeat,0)
                assert digest(result)==expected, "Byte/order mismatch"
                times.append(r["elapsed_seconds"])
            elapsed=statistics.median(times)
            rows.append({"workers":f"{lbs*fps} worker"+("s" if lbs*fps>1 else ""),"elapsed":elapsed,"throughput":77*a.repeat/elapsed,"trials":times})
    data={"packet_count":77*a.repeat,"trials":a.trials,"platform":platform.system()+" "+platform.machine(),"timing":"Capture read, classification, filtering, and PCAP write; excludes JSON serialization.","verified_byte_identity":True,"rows":rows}
    out=ROOT/"frontend"/"src"/"benchmark.json"
    out.write_text(json.dumps(data,indent=2)+"\n")
    print("Benchmark results:",out)
    print(json.dumps(data,indent=2))
if __name__=="__main__":main()
