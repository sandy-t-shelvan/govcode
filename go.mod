module github.com/sandy-t-shelvan/govcode

// Standard library only. Adding a third-party module requires an SBOM
// update and security review (see docs/SUPPLY_CHAIN.md).
//
// The patch-level go directive makes any older (vulnerable) toolchain
// refuse to build: Go 1.24.7 had 36 reachable standard-library
// vulnerabilities, and 1.27.4 had 4 (GO-2026-7038, -7049, -7051 and
// -7052); 1.27.5 has none known (govulncheck, Dec 2026).
go 1.27.5
