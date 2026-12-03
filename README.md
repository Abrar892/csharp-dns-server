# DnsServer — Authoritative DNS Server in C#

A zero-dependency authoritative DNS server in C# (.NET 8). It serves zones from
RFC 1035 master files over UDP and TCP, with a hand-rolled wire-protocol codec,
a zone-file parser, and a built-in query client. No packages, no frameworks —
just the base class library, so the interesting parts (the protocol, the lookup
rules, the server) are all visible in the source.

## What it does

- **Wire-protocol codec** (`src/DnsServer/Dns/`) — DNS message encode/decode
  with compression pointers, bounds-checked reads, and a hop limit so a
  malicious pointer loop can't hang the server. Record types: A, AAAA, NS,
  CNAME, SOA, PTR, MX, TXT, SRV (others carried as opaque data).
- **Zone files** (`src/DnsServer/Zones/`) — RFC 1035 master-file parser
  (`$ORIGIN`, `$TTL`, omitted owners/TTLs, parenthesised multi-line SOA,
  `;` comments) and an in-memory zone store implementing the RFC 1034
  §4.3.2 lookup rules: exact match, CNAME chaining (max 8 hops, then
  SERVFAIL), wildcard synthesis, and NODATA vs NXDOMAIN.
- **Authoritative server** (`src/DnsServer/Server/`) — UDP + TCP listeners,
  concurrent query handling, TC-bit truncation with TCP fallback, EDNS0-aware
  sizing, and runtime metrics (queries, UDP/TCP split, NXDOMAIN, REFUSED,
  per-type counts) printed on shutdown.
- **Query client** (`src/DnsServer/Client/`) — one UDP query with a retry and
  automatic TCP fallback when the server sets TC.

The server is authoritative-only: it answers from the zones it loaded and
never recurses. A query outside every loaded zone gets REFUSED; a missing
name inside a zone gets NXDOMAIN with the zone SOA in the authority section.

## Quick start

```bash
# Validate the example zone
dotnet run --project src/DnsServer -- check examples/example.com.zone

# Serve it on the unprivileged test port (Ctrl+C stops, prints metrics)
dotnet run --project src/DnsServer -- serve --zone examples/example.com.zone --port 5353

# In another terminal, ask it questions
dotnet run --project src/DnsServer -- query www.example.com A --port 5353
dotnet run --project src/DnsServer -- query api.example.com A --port 5353   # CNAME chase
dotnet run --project src/DnsServer -- query ghost.example.com A --port 5353 # NXDOMAIN
dotnet run --project src/DnsServer -- query www.google.com A --port 5353    # REFUSED
```

To serve on the real DNS port, run as root / with the capability and pass
`--port 53`. `--bind` pins the listen address (default `0.0.0.0`); `--verbose`
logs every query.

## Design decisions

1. **Zero dependencies.** A DNS server's core is byte-level protocol work;
   pulling in a library would hide exactly the part worth showing. The only
   test dependency is xUnit.
2. **Typed RDATA, not byte blobs.** Records are parsed into `AddressRdata`,
   `NameRdata`, `MxRdata`, `SoaRdata`, ... once, at zone load. The zone store
   and the server then work with values, never re-parse wire bytes.
3. **Compression on encode, paranoia on decode.** Encoding reuses pointers
   for repeated name suffixes (keeping replies small); decoding enforces
   bounds checks and a 10-hop pointer limit.
4. **Authoritative-only, no recursion.** Refusing out-of-zone queries instead
   of recursing keeps the threat model small: the server can only ever answer
   from data the operator loaded.
5. **UDP truncation, not silent oversize replies.** Replies over 512 bytes
   without EDNS set TC so the client retries over TCP, per RFC 1035 §4.2.2.

## Project layout

```
src/DnsServer/
  Dns/      DnsMessage codec, DomainName, record types + typed RDATA
  Zones/    ZoneFileParser (RFC 1035 master files), Zone (lookup rules)
  Server/   AuthoritativeServer (UDP + TCP), ServerMetrics
  Client/   DnsClient (query command)
  Program.cs  CLI: serve | query | check
tests/
  DnsServer.Tests/   xUnit tests (codec, parser, lookup, server answers)
  TestRunner/        reflection runner — `dotnet test` (vstest) can't run in
                     some sandboxes; the same tests run under `dotnet test`
                     on a normal machine
examples/example.com.zone
```

## Tests

```bash
dotnet build -c Release
dotnet tests/TestRunner/TestRunner.dll        # 29 tests
dotnet test                                    # same tests, normal machine
```

The two end-to-end socket tests (`TcpEndToEnd`, `UdpEndToEnd`) are gated
behind `DNS_ALLOW_TCP=1` / `DNS_ALLOW_UDP=1`: some sandboxes block outbound
UDP entirely and intercept same-process loopback TCP, so they only run where
the network is real. Everything else — codec round-trips, malformed-input
rejection, zone parsing, lookup rules, and the server's answer logic — runs
everywhere (29 tests, 0 failures).

## License

MIT — see [LICENSE](LICENSE).
