# NetScope Independent — Offline Network Traffic Analysis & Policy Simulation

NetScope is a standalone C++17, Python/FastAPI and React/TypeScript project. The native engine and synthetic data generator are newly authored implementations of general computer-networking concepts. No source, binaries, captures or textual assets from the earlier third-party Packet_analyzer repository are included. The earlier project inspired the workflow; the retained dashboard/API originated in the separately generated NetScope web add-on. The engine detects visible metadata, not encrypted content.

## Demo in 60 seconds

- Select **Sample capture** and **4 workers**.
- Run analysis without rules: 77 records, 77 forwarded, 0 dropped.
- Select **YouTube** under Block applications, run again: 77 processed, 76 forwarded, 1 dropped.
- Inspect the protocol/application charts, worker distribution and observed hostnames.
- Download the filtered PCAP and JSON report. Review History and Benchmarks.

## Windows quick start

You need Python 3.12+, Node 22.12+ (Node 22 recommended), and working MSYS2 MinGW-w64 g++ with C++17 support. You already verified these on your laptop. Git is only needed to publish. Docker is optional.

1. Extract the ZIP directly into D:\ so that D:\NetScope_Independent\README.md exists. Keep D:\Packet_analyzer unchanged. No original executable needed.
2. Open a new PowerShell:

    cd D:\NetScope_Independent
    powershell -ExecutionPolicy Bypass -File .\scripts\setup.ps1

This compiles a new dpi_engine.exe inside build, generates the original fixture, creates a Python virtual environment, installs dependencies, builds React, and runs six native/API integration tests. Setup takes a few minutes and requires ordinary internet access for dependency installation.

3. When the tests pass, start:

    powershell -ExecutionPolicy Bypass -File .\scripts\run.ps1

Open http://127.0.0.1:8001 in your browser. Leave the terminal running. Stop with Ctrl+C. If the port is occupied:

    powershell -ExecutionPolicy Bypass -File .\scripts\run.ps1 -Port 8002

Open http://127.0.0.1:8002 instead. Start in a fresh PowerShell with working g++; the scripts also prepend the compiler's directory to the process PATH for runtime DLL discovery. On the next launch, only run run.ps1.

## Original test fixture

The new capture deliberately has 77 records to make the demo familiar; the packets are freshly generated, NOT copied. It has different byte counts than the original repository.

| Case | Processed | Forwarded | Dropped |
|---|---:|---:|---:|
| No rules | 77 | 77 | 0 |
| Block YouTube | 77 | 76 | 1 |
| Block youtube.com (domain) | 77 | 76 | 1 |
| Block YouTube + Google + Facebook + Spotify | 77 | 73 | 4 |
| Block source 192.168.1.50 | 77 | 72 | 5 |

The fixture has 73 TCP and 4 UDP records, and 5,578 captured frame bytes (6,834 bytes including classic PCAP file and per-record headers). Contains invented, deterministic frames with sample application domain strings, TLS ClientHello metadata, HTTP Host headers, uncompressed DNS questions, and generic TCP packets. Destination addresses use documentation ranges; no actual network request is made. No external dataset required.

To regenerate:

    python tools/generate_capture.py

To verify a downloaded output (use the actual path to your downloaded file):

    python verify_pcap.py "C:\Users\YOUR_NAME\Downloads\filtered.pcap"

For CLI testing on Windows:

    .\build\dpi_engine.exe test_dpi.pcap filtered.pcap --json report.json --lbs 2 --fps 2 --block-app YouTube
    python verify_pcap.py test_dpi.pcap filtered.pcap

The engine accepts a schema-versioned JSON report path, 1 or 2 load balancers, 1–4 worker threads per balancer, repeated application/source-IP/domain rules. Domain rules match exact host or subdomain boundary. Application detection is heuristic and limited to listed signatures. Domain lists and application statistics describe observed input, including excluded records.

## Pipeline

```mermaid
flowchart TD
    Browser["React dashboard"] --> API["FastAPI: validation and job limits"]
    API --> Engine["C++ engine subprocess"]
    Engine --> Reader["PCAP Reader: validate and index records"]
    Reader --> Hash["Directional five-tuple hash"]
    Hash --> LB1["Load balancer 1"]
    Hash --> LB2["Load balancer 2"]
    LB1 --> FP1["Workers 1 & 2"]
    LB2 --> FP2["Workers 3 & 4"]
    FP1 --> Merge["Merge thread-local counters"]
    FP2 --> Merge
    Merge --> Writer["Write retained records in original order"]
    Writer --> PCAP["Filtered PCAP"]
    Writer --> JSON["JSON report"]
    PCAP --> Validate["API reconcile counts and output"]
    JSON --> Validate
    Validate --> Browser
    Validate --> History["SQLite session history"]
```

### What the project demonstrates
- Binary parsing: classic microsecond little-endian Ethernet PCAP 2.4, IPv4, TCP, UDP.
- Defensive bounds checking of record lengths, IPv4 lengths, TCP/UDP headers and inspected metadata.
- Directional five-tuple hashing (source/destination IP and port + protocol) keeps records with the same tuple on the same worker. Reverse directions may be assigned differently.
- Load balancers and processing workers use bounded queues, mutexes, condition variables, and orderly close/join operations.
- Workers classify packet-local TLS ClientHello SNI and HTTP Host, use port/limited protocol heuristics, and extract uncompressed DNS questions.
- Worker-local counters are combined after all threads join; a record-indexed retention mask preserves original order/bytes of retained records.
- The engine reads the capture into memory; the reader is not a live capture thread. It is a batch offline analyzer, not a streaming production firewall.
- Python validates input and output, invokes C++ without shell interpolation, and exposes JSON/PCAP downloads.
- React charts/report history; SQLite requires no separate database service.

### Scope and limitations
No live network interception, packet injection, TLS decryption or TCP stream reassembly. No IPv6, VLAN, fragmented IP, PCAPNG, nanosecond PCAP, arbitrary DNS name compression, or complete QUIC parsing. HTTPS by port is a heuristic. TLS SNI must be visible and in a complete single TCP payload. ECH and split handshakes can hide domains. QUIC label is only a UDP/443 long-header heuristic. No guarantee of application identification or real-time throughput. Synthetic fixtures are not real network traffic.

The standalone native CLI limits file size to 128 MiB and records to 1,000,000. The local web UI limits trusted uploads to 10 MiB; the public deployment turns uploads off. Only use authorized captures; no sensitive or production network captures should be published. The input parser is not a security sandbox. The public demo accepts only the bundled synthetic fixture and validated rule parameters; it has one concurrent execution, up to four worker threads, bounded session history and a global 30-analysis/minute rate limit. Session tokens are not account authentication, and public deployments are not hardened production services. Run local uploads on localhost only.

## Test suite and benchmark

    .\.venv\Scripts\python.exe -m unittest discover -s tests -v

The six tests invoke the actual native binary and verify exact byte/order identity for unfiltered and filtered outputs across worker configurations, input/rule rejections, classification boundary behavior, API counts, downloads, session isolation, trusted local uploads and public sample-only restrictions.

Run a fresh stress benchmark on your own machine:

    .\.venv\Scripts\python.exe -m tools.benchmark --repeat 10000 --trials 3
    cd frontend
    npm.cmd run build

This processes 770,000 repeated packet records for each configuration and compares SHA-256 of every retained output against the entire input for no-filter runs. It exports frontend/src/benchmark.json and the chart updates after rebuilding/restarting. Time includes capture read, classification, filtering, PCAP write; excludes JSON serialization. The packaged measurements were generated on the delivery Linux x86_64 build environment; do not present them as measurements from your laptop. More worker threads are not guaranteed to be faster. The previously measured third-party engine timings are not comparable and are not included.

## Optional Docker test

From the project root:

    docker build -t netscope-independent .
    docker run --rm -p 127.0.0.1:8001:8000 netscope-independent

Or:

    docker compose up --build

Docker serves the sample-only public configuration. Local file uploads are disabled by default. Stop the old Windows app first or change the host-side port. A multi-stage Dockerfile builds Linux C++ and React; the runtime container runs as a non-root user and binds to the hosting platform's PORT. Docker build itself was not executed during packaging; run the above to verify if Docker Desktop is available and running.

## GitHub and zero-budget deployment

Read [DEPLOYMENT.md](DEPLOYMENT.md) for exact steps, public mode, plan selection and free-tier limitations. Use the independent directory only; do not push your earlier Packet_analyzer folder.

## Credits and licensing

This is a standalone educational implementation; the workflow was inspired by perryvegehan/Packet_analyzer (https://github.com/perryvegehan/Packet_analyzer). That repository's source, binaries and packet fixtures are not redistributed. The frontend uses third-party dependencies such as React and Recharts; their original license notices are generated into the browser build and linked in the footer. Before publishing, choose an appropriate license for your own newly generated/project-authored code and retain dependency notices. No license is applied to your code without your explicit choice.

## Resume and interview

Suggested project title: **NetScope — Multithreaded Offline Packet Analysis and Policy Simulation**

After confirming it on your laptop:
- Implemented/extended an independently generated C++17 offline packet analyzer with directional flow hashing, bounded queues, per-worker counters and rule-based filtering.
- Validated retained PCAP byte integrity and original record order using synthetic captures; benchmarked 1/4/8-worker configurations over 770,000 records.
- Integrated a React/FastAPI dashboard with protocol/application analytics, configurable policy simulation, SQLite run history and downloadable PCAP/JSON reports.

Be transparent about AI-assisted implementation and accurately describe what you personally tested, understood and modified. Do not claim live firewall operation, decryption, full network accuracy, or production performance. Interview notes in [INTERVIEW.md](INTERVIEW.md).
