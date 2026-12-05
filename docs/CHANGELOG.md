# Changelog

All notable changes to stdnet, newest first. The format follows [Keep a Changelog](https://keepachangelog.com/) and
[Common Changelog](https://common-changelog.org/).

Each version opens with a short summary, then lists `Breaking`, `Added`, `Changed`, `Fixed` and `Security` entries (empty
categories are omitted). An entry is one line that says what changes for you and ends with its references. Mechanisms and
measurements live in the cited issue, pull request or guide. The GitHub releases and the Git history keep the detailed text.

## [0.6.0] - 2026-12-05

stdnet 0.6 extends the embedded profile from the W5500 echo spike to the targets of its roadmap: connect, UDP, timers and a DNS client on the W5500, the megaAVR 0-series and AVR Dx, Cortex-M with lwIP or a W5500, and ESP32 on BSD sockets. No breaking change. Nothing has run on hardware yet; the builds are cross-compiled in CI and the backends are tested against models on the host.

### Added
- Connect, send and receive datagrams, wait on timers and resolve names (DNS A query) on the W5500 context, with a status-page and an HTTP client example, for the ATmega328P, 1284P and 2560 (#3).
- Build the embedded examples for the ATmega4809 and the AVR128DA48, and run C++ coroutines from a static pool on AVR (#4).
- Use the embedded profile on Cortex-M: an lwIP raw-API backend for the Pico W, a W5500 echo server on the RP2040, builds for pico, pico2 and pico_w in CI (#5).
- Use the embedded profile on ESP32 through non-blocking BSD sockets, tested on the loopback under sanitizers, with an ESP-IDF status page built for esp32 and esp32c3 in CI (#6).

### Changed
- Include `<poll.h>` through `<sys/poll.h>` or `<lwip/sockets.h>` where it is missing, as on ESP-IDF (#6).

### Fixed
- Build the DNS parser on 16-bit `int` targets without wrapping, and believe only answers from the queried server (#3).

## [0.5.0] - 2026-12-02

stdnet 0.5 prepares the embedded profile: its specification, an AVR cross-build in CI, and a spike that runs a TCP echo server on
a W5500 with a 280-line sender kernel, measured against a callback version. It also stops a stdnet used as a dependency from
installing its headers in the host project. One change to migrate, for hosts that relied on that installation; no other breaking
change. The spike has not run on hardware yet.

### Added
- Read the embedded profile of `<network>`: the subset, the deviations (error type, no heap, interrupts, time, TLS) and the choice of ETL as the hardware layer (#2, #7, `docs/EMBEDDED.md`).
- Try the sender kernel and the W5500 echo server of the embedded spike, for the ATmega328P and the ATmega2560, against a W5500 model on the host (`stdnet_embedded_tests`) and with a footprint report (#1, `embedded/docs/FOOTPRINT.md`).
- Cross-build the embedded examples for four AVR parts in CI with the freestanding libstdc++ of modern-avr GCC 14.2, with flash, RAM and stack in the job summary and a failure when a build does not fit (#8).

### Changed
- Configure with `-DSTDNET_INSTALL=ON` to install stdnet's headers when it is a dependency (`add_subdirectory`, `FetchContent`, CPM): by default only the top-level project installs them, so the host's `cmake --install` no longer carries stdnet's headers and `config_site.hpp` (#76, #77).

## [0.4.0] - 2026-11-30

stdnet 0.4 adds TLS 1.3 behind the TAPS security parameters, with a built-in engine and OpenSSL, mbedTLS and Schannel engines, the
named module `import stdnet;` and Happy Eyeballs. No breaking change is recorded. The external audit of the built-in engine and
the measurements on ESP32 and RP2040 hardware remain open (#54, #55).

### Added
- Serve and connect with TLS 1.3 through `listen`, `initiate` and `tls::stream`, with pinning and the trust-verification sender (#33, #37, #38).
- Choose an engine: the dependency-free built-in one, OpenSSL (Linux, Windows, macOS, with the system's trust anchors), mbedTLS 3.6.3 to 3.6.8, or Schannel (#39, #42, #43, #72).
- Restrict protocols, groups, cipher suites and signature algorithms, resume sessions or use an external PSK, authenticate clients with certificates (mutual TLS), and select the server identity by SNI (#45, #46, #47, #48, #49).
- Load PEM bundles, RSA and Ed25519 keys, encrypted PKCS#8 keys and hardware-held keys as credentials (#41, #52).
- Use constant-time AES-128-GCM, secp256r1 and RSA signature verification in the built-in engine (#50, #51).
- Check TLS against Go, GnuTLS, BoringSSL, wolfSSL, rustls and NSS, with tlsfuzzer, public servers and long fuzzing in CI (#53).
- Build for ESP-IDF and pico-sdk in CI, with the TLS engines (#54).
- Import the library as a named module, `import stdnet;`, with feature-test macros in `<stdnet/version.hpp>` and a configuration checked at link time (#34, #35).
- Connect with Happy Eyeballs (RFC 8305): `initiate` races the resolved addresses (#44).

### Fixed
- Build with GCC 16 at `-O3` and `-Wextra` without warnings, checked in CI (#32, #40).

## [0.3.0] - 2026-11-18

stdnet 0.3 is a maintenance release. No breaking change.

### Fixed
- Fetch stdexec without the FetchContent warning, and refresh the project's dependencies (#29).

## [0.2.0] - 2026-10-12

stdnet 0.2 makes the `io_context` and `stdnet::task` faster, measured against Asio and raw sockets (`docs/PERF.md`). No breaking
change.

### Added
- Opt in to inline completion with `STDNET_INLINE_DEPTH=N`; the default stays 0, as it showed no gain beyond noise (#15).
- Run the benchmarks with one fast command, `bench/run.py`, with a scaling run and an epoll against poll study.

### Changed
- Scale with 2 to 8 server threads as Asio does: `io_context` makes its system calls outside its mutex (#14).
- Resume a `task` without the extra scheduling hop after each `co_await` (#12).
- Start a timer without allocating or waking the reactor, and cancel it in O(log n) (#13).
- Register descriptors once with epoll, arm `EPOLLOUT` only while a write is blocked, and poll the reactor every 256 completions (#11).

## [0.1.0] - 2026-10-11

First release of stdnet, a header-only exploration of a prospective C++29 `<network>` built on `std::execution`.

### Added
- Asynchronous TCP and UDP operations as senders, with coroutine support.
- An `io_context` with epoll on Linux and poll or WSAPoll elsewhere, timers, and synchronous and asynchronous name resolution.
- A TAPS-inspired connection layer: transport properties, preconnections, `initiate`, `listen`, and TCP and UDP connections.
- Explicit error handling with `std::error_code` and `as_expected`; end of stream is a zero-byte result.
- CMake integration as `stdnet::stdnet`, using the standard library's senders when available and a pinned NVIDIA stdexec otherwise.
- HTTP server, HTTP client and sender-only echo examples, and a benchmark suite against raw sockets and Asio.

[0.6.0]: https://github.com/ambroise-leclerc/stdnet/compare/v0.5...v0.6
[0.5.0]: https://github.com/ambroise-leclerc/stdnet/compare/v0.4...v0.5
[0.4.0]: https://github.com/ambroise-leclerc/stdnet/compare/v0.3...v0.4
[0.3.0]: https://github.com/ambroise-leclerc/stdnet/compare/v0.2...v0.3
[0.2.0]: https://github.com/ambroise-leclerc/stdnet/compare/v0.1...v0.2
[0.1.0]: https://github.com/ambroise-leclerc/stdnet/releases/tag/v0.1
