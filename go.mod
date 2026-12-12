module github.com/DevCop95/obliteratus

// Minimum toolchain. Pinned to the newest patched 1.26.x because govulncheck
// finds reachable standard-library vulnerabilities (net, net/http, crypto/*)
// in every earlier release: 20 in 1.25/1.26.0-1.26.2, 18 still present in
// 1.26.3, and 1.26.9 still carried GO-2026-6809 (crypto/x509) and
// GO-2026-6859 (net/http MaxBytesReader header race). CI reads this directive
// via actions/setup-go's go-version-file, so the floor is enforced on every run.
go 1.26.11

require (
	// Pseudo-version on purpose: v1.5.3 is the newest tag and it still builds
	// client frame masks with math/rand (GO-2026-6278). The fix has been on
	// master since d67f4185 but was never tagged, so this pins the commit —
	// it is the exact version the advisory names as fixed.
	github.com/gorilla/websocket v1.5.4-0.20240701034025-d67f41855da4
	golang.org/x/sys v0.51.0
	modernc.org/sqlite v1.64.0
)

require (
	github.com/dustin/go-humanize v1.1.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/ncruces/go-strftime v1.1.0 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	golang.org/x/net v0.63.0 // indirect
	modernc.org/libc v1.80.1 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.12.1 // indirect
)
