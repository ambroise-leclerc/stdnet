# stdnet — a prospective C++29 `<network>`

C++26 provides the sender/receiver model. stdnet is a header-only experiment in how a future
C++ networking library could use that model. Its public API has four main features:

* **sender/receiver everywhere** — every asynchronous operation is a `std::execution` sender,
  usable with sender algorithms or `co_await`-ed in `std::execution::task`;
* **two layers** — a socket layer shaped after P2762 (`async_accept`, `async_receive`,
  `async_write`, …) and a TAPS connection layer after P3185/P3482 (`preconnection`,
  `initiate`, `listen`, `connection`);
* **no data lost in the error channel** — byte counts are values, end of stream is
  `set_value(0)`, and `| as_expected` turns `error_code`s into `std::expected` values;
* **secure by default** — the TAPS layer requires an explicit opt-out for cleartext, and
  `security_parameters{}` gives TLS 1.3 with the built-in engine, or OpenSSL or mbedTLS
  ([docs/TLS.md](docs/TLS.md)).

The specification is in [docs/SPEC.md](docs/SPEC.md); the survey of the papers it is based on
is in [docs/RESEARCH.md](docs/RESEARCH.md); measurements against raw sockets and Asio are in
[docs/PERF.md](docs/PERF.md).

## Performance

![stdnet against BSD sockets and Asio: server CPU per operation, headline findings](docs/infographic.png)

With the reactor of [#11](https://github.com/ambroise-leclerc/stdnet/issues/11)
(persistent per-descriptor state, epoll registered once, writability armed only while a write is
blocked), stdnet makes **no heap allocation and no `epoll_ctl` per operation** (it made 2–3
allocations per message), and its server CPU per small echo message at 16 connections is the
same as raw `poll(2)` sockets within noise (ratio 1.00, 95 % CI 0.88–1.12×; +4 % before) and as
Asio. The epoll backend costs at most 4 % more CPU than the poll backend with every connection
active (paired study, margin 10 %), and 0.56× / 0.24× with 2 000 / 10 000 mostly idle
connections. `stdnet::task` (a `std::execution::task` bound to the io_context,
[#12](https://github.com/ambroise-leclerc/stdnet/issues/12)) posts one completion per operation like the sender API
(it posted two) and costs the same CPU (ratio 0.96–1.01). Timers start without allocation, faster than Asio ([#13](https://github.com/ambroise-leclerc/stdnet/issues/13)). Known, tracked inefficiencies: HTTP p99 latency (1.5× Asio here, not significant after
correction for multiple tests), compile time. The black ticks of the figure are stdnet before the
rework. The figure comes from the single performance test, `python3 bench/run.py` (about 100
seconds, server and load generator pinned to one core each, interleaved repetitions) and the
paired epoll / poll study (`--only backend`, 7 minutes); its source data are in
`bench/results/timer-queue/` (baseline `bench/results/2026-10-12-figure/before-0ec17e8/`) and `bench/results/2026-10-12-backend/`, and it is drawn by
`python3 bench/infographic.py <results> docs/infographic.png [<baseline results> [<backend study>]]`.
Two runs of the same binary differ by about ±5 % in CPU per operation, so read small differences
with that in mind; the counters (allocations, completions) are exact. Method and statistics:
[docs/PERF.md](docs/PERF.md).

### Threads

![Echo throughput with 1 to 8 server threads on one io_context](docs/scaling.png)

With several threads running one `io_context`, stdnet used to get *slower*: every system call was
made under the context's single mutex, so a second thread only queued on it (0.75–0.91× of one
thread's throughput with 2–8 threads, 15–128 µs of mutex waiting per message). Since
[#14](https://github.com/ambroise-leclerc/stdnet/issues/14) the system calls are made outside the
mutex, and on a 12-core machine, each server thread on its own physical core and the load
generator on others, stdnet scales like Asio and raw epoll up to 4 threads (about 2.0× with 2
threads, 2.7× with 4, 256 connections; the dashed line is stdnet before the change, measured in
an earlier campaign on the same machine). At 8 threads all three flatten or fall and stdnet is
the lowest with 16 connections; why is not established. Reproduce with
`python3 bench/run.py --only scaling --reps 5 --scaling-conns 256 16`, draw with
`python3 bench/scaling_figure.py <results> docs/scaling.png [<baseline results>]`; method and
data in [docs/PERF.md](docs/PERF.md#multi-thread-scaling-14).

## Example

```cpp
#include <network>
namespace net = stdnet;          // std::net in the standard
namespace ex  = stdnet::ex;      // std::execution
using net::ip::tcp;

net::task<void> serve(tcp::socket s) {   // net::task: a std::execution::task bound to the io_context
    char buf[4096];
    while (std::size_t n = co_await net::async_receive(s, net::buffer(buf)))   // 0 = end of stream
        co_await net::async_write(s, net::buffer(buf, n));
}

net::task<void> accept_loop(tcp::acceptor& acc, ex::counting_scope& scope,
                           net::io_context::scheduler_type sch) {
    for (;;) {
        tcp::socket s = co_await net::async_accept(acc);
        // log_errors: see examples/http_hello.cpp (spawn only takes senders that cannot fail)
        ex::spawn(ex::starts_on(sch, log_errors(serve(std::move(s)))), scope.get_token());
    }
}
```

With the TAPS layer, the application states what it needs and the library picks the transport:

```cpp
net::preconnection pc(net::remote_endpoint().with_hostname("example.com").with_port(80),
                      net::transport_properties::reliable_stream(),
                      net::security_parameters::disabled());     // cleartext must be explicit
net::connection conn = co_await net::initiate(sch, std::move(pc));
co_await net::async_send(conn, net::buffer(request));
```

A TLS server states the identity it presents; the listener performs the handshakes:

```cpp
auto id = net::tls::credentials::from_pem(chain_pem, key_pem);
net::listener l = net::listen(ctx, net::preconnection(net::local_endpoint().with_port(8443),
    net::transport_properties::reliable_stream(),
    net::security_parameters{}.local_identity(id).alpn({"http/1.1"})));
net::connection c = co_await net::async_accept(l);              // TLS 1.3 handshake done
```

A TLS client states how it authenticates the server (here, by pinning its certificate's key):

```cpp
net::preconnection pc(net::remote_endpoint().with_hostname("device.local").with_port(8443),
                      net::transport_properties::reliable_stream(),
                      net::security_parameters{}.pinned_server_certificate({server_cert}));
net::connection conn = co_await net::initiate(sch, std::move(pc)); // server authenticated
```

Complete programs: [examples/http_hello.cpp](examples/http_hello.cpp) (HTTP/1.1 server, one
coroutine per connection), [examples/https_hello.cpp](examples/https_hello.cpp) (the same over
TLS, with the TAPS layer and with `tls::stream`), [examples/taps_get.cpp](examples/taps_get.cpp) (HTTPS or HTTP client over
the TAPS API), [examples/echo_senders.cpp](examples/echo_senders.cpp) (sender algorithms only).

## Building

Requirements: C++23 compiler (GCC 13+, Clang 18+, MSVC 17.10+), CMake 3.25+.

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build
```

`std::execution` comes from the standard library when it provides senders
(`__cpp_lib_senders`); otherwise CMake fetches NVIDIA's [stdexec](https://github.com/NVIDIA/stdexec)
(pinned commit). Consume stdnet with `add_subdirectory` / `FetchContent` and link
`stdnet::stdnet`.

### Configuration

The library is configured once per program, by CMake cache options written to the generated
header `<stdnet/config_site.hpp>` (like libc++'s `__config_site`), which every header and the
module include:

| Option | Default | Effect |
|---|---|---|
| `STDNET_BACKEND` | `auto` | `auto`: epoll on Linux, poll on other POSIX systems, WSAPoll on Windows; `poll`: poll(2) everywhere on POSIX |
| `STDNET_INLINE_DEPTH` | `0` | Nested inline completions per thread (0 keeps every completion queued, SPEC D3; #15) |
| `STDNET_REACTOR_INTERVAL` | `256` | Completions run before the reactor is polled again ([PERF](docs/PERF.md)) |
| `STDNET_ENABLE_STATS` | `OFF` | Reactor counters in `io_context::stats()` (benchmarks) |
| `STDNET_USE_STDEXEC` | `OFF` | Use stdexec even when the standard library has senders |
| `STDNET_TLS_ENGINE` | `builtin` | Engine of the TAPS layer ([TLS](docs/TLS.md)): `builtin` (TLS 1.3 client and server, no dependency), `openssl` (OpenSSL 3, Web PKI), `mbedtls` (mbedTLS 3.6), `none` (no TLS: `security_parameters{}` reports `not_supported`) |
| `STDNET_TLS_MAX_RECORD` | `16384` | Built-in engine: largest record, advertised with RFC 8449 `record_size_limit` (smaller buffers on embedded targets) |
| `STDNET_TLS_MAX_HANDSHAKE` | `16384` | Built-in engine: largest handshake message accepted |

```sh
cmake -S . -B build -DSTDNET_BACKEND=poll -DSTDNET_INLINE_DEPTH=8
```

The settings name the namespace that holds every stdnet entity (`stdnet::inline
cfg_epoll_i0_r256_s0_x1_t1_m16384_h16384`, never named by user code), so two translation units built with
different settings cannot exchange stdnet types: the program fails to link instead of silently
violating the ODR (MSVC also reports `LNK2038` through `#pragma detect_mismatch`). Without CMake
the header is absent and the defaults apply. Defining the former macros (`-DSTDNET_INLINE_DEPTH=8`,
`-DSTDNET_FORCE_POLL`, `-DSTDNET_ENABLE_STATS`) still works in header mode for compatibility, but
it is not the documented mechanism and has no effect on an imported module.

### Feature detection

`<stdnet/version.hpp>` is the analogue of `<version>`: macros only, with SD-6 date values
(`STDNET_LIB_SOCKETS`, `STDNET_LIB_TAPS`, `STDNET_LIB_AS_EXPECTED`, `STDNET_LIB_TASK`,
`STDNET_LIB_TLS`), absent
when the feature is. The same values are `inline constexpr long stdnet::lib_sockets`, ... (0 when
absent), which also work after `import stdnet;`. A feature that is absent keeps its declaration
where possible and fails to compile when used, so the interface does not change between
configurations.

### Named module

```sh
cmake -S . -B build -G Ninja -DSTDNET_BUILD_MODULE=ON -DCMAKE_CXX_COMPILER=clang++-18
```

builds the module `stdnet` (`src/stdnet.cppm`, CMake 3.28+, Ninja or Visual Studio). Link
`stdnet::module` and write `import stdnet;`; the examples are also built that way
(`*_module`). Named modules export no macro (P2465R3): include `<stdnet/version.hpp>` next to the
import for the feature macros, and include `<coroutine>` (or `import std;`) before defining a
coroutine. The module has the configuration of the build that produced it; compile definitions of
a consumer do not reach it. Tested with Clang 18 and 21 (libstdc++). GCC 15 refuses the module:
stdexec, included in the global module fragment, exposes TU-local entities.

## Status

Version 0.2. Tested on Linux with GCC 13 and Clang 18, with the epoll and poll backends, under
AddressSanitizer, UndefinedBehaviorSanitizer and ThreadSanitizer. The macOS (poll) and Windows
(WSAPoll) code paths are written and in the CI matrix but not yet verified. TLS 1.3 is available
as a server and as a client: the built-in engine authenticates servers by pinning or a
trust-verification sender and is reviewed for constant time on x86-64 and Cortex-M (no external
audit); the OpenSSL and mbedTLS engines add Web PKI validation (see [docs/TLS.md](docs/TLS.md)).
QUIC and the other extensions listed in SPEC §10 are not implemented.

## Development and releases

`develop` is the default branch and the integration branch for ongoing work. Create
feature and fix branches from `develop`, and target `develop` with their pull requests.

`main` is reserved for official releases. To prepare a release, open a pull request
from `develop` to `main`. Merging requires an up-to-date branch and all nine CI checks
to pass, including platform builds, sanitizers, and the benchmark smoke test. These
requirements also apply to administrators; force pushes and branch deletion are disabled.
No additional reviewer approval is required.

After merging the release pull request, create the version tag (for example, `v0.1`)
on the released commit in `main` and publish the corresponding GitHub release. Merge
`main` back into `develop` before continuing development so both branches share the
release history. Release fixes follow the same pull request and CI requirements.

## License

Apache License v2.0 with LLVM Exceptions.
