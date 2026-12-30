# 0001 — P0 foundations

Status: accepted for P0.

1. Canonical JSON is profile `corro-jcs-1`: RFC 8785 restricted to integers within ±(2^53−1); member names
   sort by UTF-16 code units; product schemas use ASCII keys only. Decimals are fixed-point integers
   (CVSS in tenths, EPSS in parts per 100 000, confidence in basis points).
2. Structured hashes use the frame `"CORRO-H1" || u16 len(domain) || domain || u64 len(payload) || payload`
   under SHA-256; every domain is registered in `corro_model::hash::domains`. Artifact content digests are
   plain SHA-256; BLAKE3 keys the internal blob store.
3. Timestamps are RFC 3339 UTC with exactly six fractional digits and a `Z` suffix; durations are ISO 8601
   restricted to days, hours, minutes and seconds.
4. Identifiers are `<prefix>-<32 hex>`: the first 128 bits of the framed hash of the natural key.
5. Exit codes 0–4 are as designed; 5 (`refused`) and 6 (`custody-not-intact`) are added. Findings over the
   threshold (4) take precedence over incomplete coverage (3).
6. The P0 analyzer sandbox is a Wasmtime component without filesystem, network, environment or real clocks.
   P0 spawns no processes.
7. Scope: a URL target is also matched, through its host, by domain, IP and CIDR entries. Skew widens bounded
   window edges and blackout edges alike, so tolerance never shrinks a prohibition.
8. Risk-order policy v1: four tiers (KEV and reachable or exposed; KEV; EPSS ≥ 0.10; CVSS band), tie-breaks
   reachability → criticality → exposure → CVSS score → dedup key; unknown reachability, criticality and
   exposure and missing CVSS never demote. A KEV or EPSS catalogue that was never imported counts as
   "not listed" and is stated in the explanation (pending owner confirmation).
9. Without `--strict-coverage`, partial coverage does not change the exit code but is always reported.
