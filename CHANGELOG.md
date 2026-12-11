# Changelog

All notable changes to ZoneLint are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-11

### Added

- DNSSEC audit now cryptographically verifies the chain of trust and RRSIGs
  (RFC 4035 5.3.2 signed-data construction, RFC 6605 ECDSA, RFC 4034 key tag
  and DS digest), harvesting NSEC/NSEC3 from negative responses with the EDNS0
  DO bit set. New findings: DNS-DNSSEC-010 (RRSIG failed cryptographic
  verification, high) and DNS-DNSSEC-011 (chain of trust validated, pass).

### Changed

- Dependencies updated: miekg/dns v1.1.74, golang.org/x/net v0.65.0,
  golang.org/x/sys v0.51.0, Go toolchain go1.27.5. CI pins updated:
  govulncheck v1.11.0, osv-scanner v2.7.1, staticcheck v0.8.2, gosec v2.30.0,
  sigstore/cosign-installer v4.1.4 with cosign v3.1.6,
  anchore/sbom-action download-syft v0.24.4, Makefile staticcheck 2026.2.2.

### Security

- Go toolchain go1.27.5 fixes GO-2026-7038 (excessive memory consumption from
  unused JSON errors in encoding/json). govulncheck reports no
  vulnerabilities.

## [0.1.0] - 2026-09-15

### Added

- DNS and delegation audit: parent NS vs. child NS, glue, A/AAAA, lame
  delegation, stale/missing glue, unreachable or inconsistent NS.
- Authoritative server probing: UDP/TCP reachability, AA flag, SOA/NS
  presence, EDNS support, response consistency.
- SOA validation: MNAME, RNAME, serial format, refresh/retry/expire/minimum.
- Bounded AXFR assessment with per-server record limits.
- DNSSEC validation: DNSKEY/RRSIG/DS parsing, chain of trust, key tag,
  algorithm, digest, inception/expiration, NSEC/NSEC3.
- TTL policy profiles: conservative, balanced, agile.
- CAA validation, CNAME loop/dangling detection, private-address
  classification, and wildcard detection.
- Opt-in active scans: AXFR and recursion checks, subject to the query budget.
- Query budget enforcement: max queries, QPS, concurrency, per-server timeout.
- Output formats: human report, versioned JSON, and optional SARIF.
- CLI flags: `--json`, `--format`, `--active`, `--resolver`, `--profile`,
  `--fail-on`, `--timeout`, `--max-qps`, `--max-queries`, `--no-color`,
  `--quiet`, `--verbose`, `--show-axfr-records`, `version`.
- Documentation, CI gate, and cross-platform release pipeline.
