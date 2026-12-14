# Week 1 network capture (Part C)

This Go utility uses libpcap through `gopacket/pcap` to passively record matching network packets into a standard `.pcap` file. It does not initiate a connection or change a service. The pcap is the capture artifact for the first milestone; parsing negotiated cipher suites and X.509 certificate metadata into `out/network.json` is the next fingerprinter step.

The JSON output must follow the shared contract in `../README.md`: `service`, `algorithm`, `key_size`, `usage`, `source`, `location`, and `confidence`. Keep the sample in `out/network.json` unchanged until a real capture has been parsed and mapped to a service listed in `../contract/services.json`.

## Requirements

- Go 1.22 or newer
- Npcap installed on Windows (or libpcap on Linux/macOS). A native Windows build also needs the Npcap SDK and a C compiler for Go cgo; on Linux, install the libpcap development package.
- Permission to capture on the selected network interface; Windows may require an elevated terminal
- An authorized TLS connection on the interface during the capture window

## Capture a handshake

From this directory, list interfaces:

```powershell
go run . -list
```

Start the capture using the interface name shown by that command. For a test connection, open another terminal and connect to an authorized HTTPS service while the capture runs.

```powershell
go run . -interface "\Device\NPF_{INTERFACE-GUID}" -filter "tcp port 443" -duration 20s -output ../out/tls-handshake.pcap
```

Use a narrower filter when you know the server IP:

```powershell
go run . -interface "\Device\NPF_{INTERFACE-GUID}" -filter "host 203.0.113.10 and tcp port 443" -duration 20s -output ../out/tls-handshake.pcap
```

The interface name and IP above are examples; replace them with your capture interface and an authorized target. The capture records packets matched during the time window, so generate the test HTTPS connection while it is running.

## Inspect the saved capture

If Wireshark/TShark is installed, inspect handshake fields with:

```powershell
tshark -r ../out/tls-handshake.pcap -Y "tls.handshake" -T fields -e frame.number -e ip.src -e ip.dst -e tls.handshake.type -e tls.handshake.ciphersuite -e tls.handshake.certificate
```

TLS 1.3 encrypts most handshake messages after ServerHello, so a passive packet capture may not expose certificate details. Certificate extraction for TLS 1.3 requires authorized session secrets or an endpoint telemetry source. Record that limitation in the finding rather than guessing metadata.

