<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/mesosphere-banner-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/mesosphere-banner-light.png">
    <img alt="HELIOSPHERE SECURITY MESOSPHERE" src="assets/mesosphere-banner-dark.png" width="100%">
  </picture>
</p>

# mesosphere

Shared egress policy, CIDR, IPv4-in-IPv6 canonicalisation, and L4 network rule engine for
Heliosphere (`gravitywell` and `ionosphere`).

- **License:** [GPL-3.0-only](LICENSE)
- **Rust crate (`src/`):** `#![forbid(unsafe_code)]`, hard cap ≤10 third-party crates.
- **C11 twin (`c/`):** Fil-C & `aarch64`-safe implementation for `ionosphere`.
- **Golden corpus (`corpus/mesosphere_corpus.json`):** Single source of truth for Rust, C11, and Python parity.
