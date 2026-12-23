# NetScope interview guide

## 30-second introduction
NetScope is an offline network traffic analysis and policy simulation project. The independent C++ engine processes packet captures with multithreaded load balancing, classifies supported packets using visible metadata, and creates filtered PCAP and JSON reports. FastAPI integrates the native executable with a React dashboard so analysts can inspect packet statistics, configure filtering policies and download results. I use synthetic fixtures to test rules, byte integrity and worker accounting.

## What problem does it solve?
Large packet captures are difficult to read manually. NetScope summarizes traffic by application/protocol, shows recognizable domain names, and allows testing a policy against a stored capture without affecting a real network.

## How is it implemented?
1. Read the 24-byte PCAP header and per-record 16-byte headers, then packet bytes.
2. Validate Ethernet, IPv4, TCP/UDP lengths, rejecting unsupported captures.
3. Hash the directional five-tuple; select LB first and worker within that LB.
4. Worker reads visible TLS SNI, HTTP Host, DNS question or port/protocol metadata. Classifies with domain-boundary matching.
5. Apply app, source IP or exact-domain/subdomain blocking. Store a keep/drop byte for each record.
6. Join threads. Aggregate local counters. Write selected records in input order. Emit JSON.
7. FastAPI checks output/report counts and serves dashboard, artifacts and per-browser SQLite history.

## Most important questions
- Why C++? Direct byte handling, predictable resource control and standard concurrency primitives; Python handles integration, not native classification.
- What is a PCAP? A binary capture of packets and timestamps, not a live network connection.
- What is DPI? Inspection beyond outer addressing, looking at application-layer metadata when visible. Here no TLS decryption or reassembly.
- What is SNI? The TLS handshake's server name extension, when available in plaintext. ECH or incomplete packets can prevent extraction.
- What is a five-tuple? Source IP, destination IP, source port, destination port and transport protocol. This project hashes directional flows; it is not a bidirectional state table.
- Why multithreaded? Partition classification work; experiment with concurrency rather than assume scaling.
- How avoid races? Bounded queue locks protect shared queue state. Each worker owns its counters and unique record indexes. Main thread merges after joining workers.
- How ensure order? Write retained original record bytes sequentially by their input record index after processing.
- Why can one worker outperform eight? Context switches, queue contention, hashing/distribution cost, shared resources, short packets, and host CPU limits.
- What tests prove correctness? Synthetic known counts, exact filtered record bytes/order on known fixture, hash comparison of unfiltered outputs across stress runs, malformed-input tests and real API integration.
- What next? Streaming bounded-memory processing, more protocols, TCP reassembly, further parser fuzzing and sandboxing, improved authentication and storage for any real deployment.

## Demonstration script
Run no-filter sample, then block YouTube. Explain 77 input, 76 forwarded and 1 dropped. Show protocol/application charts and worker distribution, download filtered capture/JSON, check record count, and show benchmark page. Clarify the demo's fixture is synthetic and that blocking removes records from the output PCAP, not packets from a real network.
