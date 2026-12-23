"""NetScope API: runs the locally built, independent NetScope CLI without a shell."""
import ipaddress
import json
import math
import os
import re
import shutil
import sqlite3
import subprocess
import threading
import time
import uuid
from pathlib import Path
from contextlib import contextmanager
from fastapi import FastAPI, File, Form, Header, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, ValidationError
from .pcap import InvalidCapture, inspect_capture

ADDON = Path(__file__).resolve().parents[1]
ROOT = ADDON
ENGINE = Path(os.environ.get("NETSCOPE_ENGINE", ROOT / "build" / ("dpi_engine.exe" if os.name=="nt" else "dpi_engine"))).resolve()
SAMPLE = Path(os.environ.get("NETSCOPE_SAMPLE", ROOT / "test_dpi.pcap")).resolve()
DATA = Path(os.environ.get("NETSCOPE_DATA", ADDON / ".netscope-data")).resolve()
ALLOW_UPLOAD = os.environ.get("NETSCOPE_LOCAL_UPLOADS", "0") == "1"
MAX_BYTES = int(os.environ.get("NETSCOPE_MAX_BYTES", str(10*1024*1024)))
TIMEOUT = int(os.environ.get("NETSCOPE_TIMEOUT", "45"))
TTL = 24 * 3600
APPS = ["YouTube","Google","Facebook","Instagram","Twitter/X","Netflix","Amazon","Microsoft","Apple","WhatsApp","Telegram","TikTok","Spotify","Zoom","Discord","GitHub","Cloudflare","HTTP","HTTPS","DNS","Unknown","TLS","QUIC"]
app = FastAPI(title="NetScope", version="1.0")
gate = threading.BoundedSemaphore(1)
db_lock = threading.RLock()
rate_lock = threading.Lock()
recent_runs: list[float] = []

@contextmanager
def db():
    DATA.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DATA / "history.sqlite3")
    conn.row_factory = sqlite3.Row
    conn.execute("CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, owner TEXT NOT NULL, created REAL NOT NULL, name TEXT NOT NULL, report TEXT NOT NULL, rules TEXT NOT NULL)")
    try:
        with conn:
            yield conn
    finally:
        conn.close()

def session(value: str | None):
    if not value or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise HTTPException(401, "Missing or invalid session.")
    return value

class Options(BaseModel):
    lbs: int = Field(default=2, ge=1, le=2)
    fps: int = Field(default=2, ge=1, le=4)
    block_apps: list[str] = Field(default_factory=list, max_length=10)
    block_ips: list[str] = Field(default_factory=list, max_length=10)
    block_domains: list[str] = Field(default_factory=list, max_length=10)

def cli_args(options):
    if not ALLOW_UPLOAD and options.lbs * options.fps > 4:
        raise HTTPException(400, "Public demo is limited to four Fast Path workers.")
    args = ["--lbs", str(options.lbs), "--fps", str(options.fps)]
    for name in options.block_apps:
        if name not in APPS: raise HTTPException(400, "Unsupported application.")
        args.extend(["--block-app", name])
    for ip in options.block_ips:
        try: ip = str(ipaddress.IPv4Address(ip))
        except ValueError: raise HTTPException(400, "Invalid IPv4 address.")
        args.extend(["--block-ip", ip])
    for domain in options.block_domains:
        domain = domain.lower().rstrip(".")
        if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", domain):
            raise HTTPException(400,"Invalid domain. Use example.com format.")
        args.extend(["--block-domain",domain])
    return args

@app.middleware("http")
async def limit_request(request: Request, call_next):
    if request.url.path.startswith("/api/analyze") and request.method == "POST":
        if request.url.path.endswith("upload") and not ALLOW_UPLOAD:
            return JSONResponse({"detail":"Uploads disabled in public demo mode."}, status_code=403)
        length = request.headers.get("content-length")
        if length is None or not length.isdigit():
            return JSONResponse({"detail":"Content-Length required."}, status_code=411)
        limit = MAX_BYTES+65536 if request.url.path.endswith("upload") else 16384
        if int(length) > limit: return JSONResponse({"detail":"Request exceeds size limit."}, status_code=413)
    response = await call_next(request)
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response

@app.get("/api/health")
def health():
    return {"ready":ENGINE.is_file() and SAMPLE.is_file(), "uploads_enabled":ALLOW_UPLOAD,
            "max_bytes":MAX_BYTES,"applications":APPS,"mode":"local" if ALLOW_UPLOAD else "sample-only"}

def cleanup(conn, owner):
    ids = [r["id"] for r in conn.execute("SELECT id FROM jobs WHERE created < ?", (time.time()-TTL,))]
    ids += [r["id"] for r in conn.execute("SELECT id FROM jobs WHERE owner=? ORDER BY created DESC LIMIT -1 OFFSET 9",(owner,))]
    ids += [r["id"] for r in conn.execute("SELECT id FROM jobs ORDER BY created DESC LIMIT -1 OFFSET 99")]
    for ident in set(ids):
        conn.execute("DELETE FROM jobs WHERE id=?", (ident,))
        shutil.rmtree(DATA / ident, ignore_errors=True)

def validate_report(report, before, after, options):
    required = ["total_packets","total_bytes","forwarded","dropped","tcp_packets","udp_packets"]
    if not isinstance(report,dict) or report.get("schema_version") != 1 or any(type(report.get(k)) is not int or report[k]<0 for k in required):
        raise ValueError("Invalid engine report format.")
    if report["total_packets"] != before["packets"] or report["total_bytes"] != before["packet_bytes"] or report["forwarded"] != after["packets"] or report["forwarded"]+report["dropped"] != report["total_packets"]:
        raise ValueError("Report/PCAP counts do not reconcile.")
    if report["tcp_packets"]+report["udp_packets"] != report["total_packets"]: raise ValueError("Protocol counts mismatch.")
    for key,n in [("workers",options.lbs*options.fps),("load_balancers",options.lbs)]:
        vals=report.get(key)
        if not isinstance(vals,list) or len(vals)!=n or any(type(v) is not int or v<0 for v in vals) or sum(vals)!=report["total_packets"]: raise ValueError("Worker accounting mismatch.")
    vals=report.get("applications")
    if not isinstance(vals,dict) or any(type(v) is not int or v<0 for v in vals.values()) or sum(vals.values())!=report["total_packets"]: raise ValueError("Application accounting mismatch.")
    if not isinstance(report.get("domains"),dict) or any(not isinstance(v,str) for v in report["domains"].values()): raise ValueError("Domain data invalid.")
    for k in ["elapsed_seconds","packets_per_second"]:
        v=report.get(k)
        if type(v) not in (float,int) or not math.isfinite(v) or v<0: raise ValueError("Invalid performance measurement.")

def run_analysis(owner, options, upload=None):
    args=cli_args(options)
    if not ALLOW_UPLOAD:
        now = time.monotonic()
        with rate_lock:
            recent_runs[:] = [t for t in recent_runs if now-t < 60]
            if len(recent_runs) >= 30:
                raise HTTPException(429, "Demo rate limit reached. Try in a minute.")
            recent_runs.append(now)
    if not ENGINE.is_file(): raise HTTPException(503,"NetScope executable not found. Run the setup script.")
    if not gate.acquire(blocking=False): raise HTTPException(429,"An analysis is running. Try again shortly.")
    ident=uuid.uuid4().hex
    folder=DATA/ident
    saved=False
    try:
        folder.mkdir(parents=True)
        source=folder/"input.pcap"
        result=folder/"filtered.pcap"
        report_path=folder/"report.json"
        if upload is None:
            if not SAMPLE.is_file(): raise HTTPException(503,"Sample capture not found.")
            if SAMPLE.stat().st_size>MAX_BYTES: raise HTTPException(413,"Sample exceeds limit.")
            shutil.copyfile(SAMPLE,source)
            name="test_dpi.pcap"
        else:
            name=Path((upload.filename or "capture.pcap").replace("\\","/")).name[:120]
            if not name.lower().endswith(".pcap"): raise HTTPException(400,"Choose a .pcap file.")
            total=0
            with source.open("wb") as f:
                while chunk:=upload.file.read(1024*1024):
                    total+=len(chunk)
                    if total>MAX_BYTES: raise HTTPException(413,"Capture exceeds size limit.")
                    f.write(chunk)
        try: before=inspect_capture(source,MAX_BYTES)
        except InvalidCapture as e: raise HTTPException(400,str(e))
        if not before["packets"]: raise HTTPException(400,"Empty capture.")
        with (folder/"engine.log").open("wb") as log:
            try:
                execution=subprocess.run([str(ENGINE),str(source),str(result),"--json",str(report_path),*args],
                    cwd=folder,stdout=log,stderr=subprocess.STDOUT,timeout=TIMEOUT,check=False)
            except subprocess.TimeoutExpired: raise HTTPException(504,"Analysis timed out.")
            except OSError: raise HTTPException(503,"Cannot launch the C++ engine.")
        if execution.returncode or not report_path.is_file() or not result.is_file():
            raise HTTPException(422, f"Engine failed to process capture (exit {execution.returncode}). Check engine configuration." if ALLOW_UPLOAD else "Engine failed to process this capture.")
        try:
            if report_path.stat().st_size>8*1024*1024: raise ValueError("Report too large.")
            report=json.loads(report_path.read_text(encoding="utf-8"))
            after=inspect_capture(result,MAX_BYTES)
            validate_report(report,before,after,options)
        except (ValueError,TypeError,KeyError,OSError) as e: raise HTTPException(422,"Engine output failed validation.")
        source.unlink()
        (folder/"engine.log").unlink()
        created=time.time()
        with db_lock, db() as conn:
            cleanup(conn,owner)
            conn.execute("INSERT INTO jobs VALUES (?,?,?,?,?,?)",(ident,owner,created,name,json.dumps(report),options.model_dump_json()))
        saved=True
        return {"id":ident,"name":name,"created":created,"report":report,"rules":options.model_dump()}
    finally:
        if upload is not None: upload.file.close()
        if not saved: shutil.rmtree(folder,ignore_errors=True)
        gate.release()

@app.post("/api/analyze/sample")
def analyze_sample(options:Options,x_session: str|None=Header(None)):
    return run_analysis(session(x_session),options)

@app.post("/api/analyze/upload")
def analyze_upload(file:UploadFile=File(...),options:str=Form("{}"),x_session:str|None=Header(None)):
    if not ALLOW_UPLOAD: raise HTTPException(403,"Uploads disabled.")
    try: config=Options.model_validate_json(options)
    except ValidationError: raise HTTPException(400,"Invalid analysis settings.")
    return run_analysis(session(x_session),config,file)

@app.get("/api/history")
def history(x_session:str|None=Header(None)):
    owner=session(x_session)
    with db_lock,db() as conn:
        rows=conn.execute("SELECT * FROM jobs WHERE owner=? AND created>=? ORDER BY created DESC LIMIT 10",(owner,time.time()-TTL)).fetchall()
    return [{"id":r["id"],"name":r["name"],"created":r["created"],"report":json.loads(r["report"]),"rules":json.loads(r["rules"])} for r in rows]

@app.get("/api/jobs/{ident}/{kind}")
def download(ident:str,kind:str,x_session:str|None=Header(None)):
    owner=session(x_session)
    if kind not in ("pcap","json"): raise HTTPException(404)
    with db_lock,db() as conn:
        exists=conn.execute("SELECT 1 FROM jobs WHERE id=? AND owner=? AND created>=?",(ident,owner,time.time()-TTL)).fetchone()
    if not exists: raise HTTPException(404,"Report not found or expired.")
    path=DATA/ident/("filtered.pcap" if kind=="pcap" else "report.json")
    if not path.is_file(): raise HTTPException(404,"Artifact expired.")
    return FileResponse(path,filename="filtered.pcap" if kind=="pcap" else "report.json",media_type="application/octet-stream" if kind=="pcap" else "application/json")

DIST=ADDON/"frontend"/"dist"
if DIST.is_dir():
    app.mount("/",StaticFiles(directory=DIST,html=True),name="frontend")
else:
    @app.get("/")
    def index(): return {"message":"Build frontend with npm run build, then restart backend."}
