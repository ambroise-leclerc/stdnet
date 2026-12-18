# The embedded profile of `<network>`

This document specifies the **embedded profile** of [SPEC.md](SPEC.md): the subset of `<network>`
that a microcontroller implementation provides, and its documented deviations (#2). It is the
reference for the profile issues: the spike (#1), the cross-builds (#8), the hardware layer (#7)
and the per-part profiles (#3 to #6), tracked by #9.

**Status: specification.** Nothing in this document is implemented yet, and the names it introduces
(`net::error_code`, `io_context<Sockets, Timers>`, `net::steady_clock`) are a proposal that the
spike confirms or changes. The spike (#1) is a
go/no-go gate: it measures a sender kernel and a W5500 echo server on AVR against a callback
baseline, and this text is revised with its results. The TLS side of the embedded story (Cortex-M
and ESP32, built-in and mbedTLS engines) is already measured; see [TLS.md](TLS.md).

## 1. Principle

**Code written against the profile compiles and behaves the same against hosted stdnet.** The
profile removes and restricts; it never adds a name or changes a meaning that hosted stdnet does
not have. An embedded program is therefore developed and tested on a PC, then rebuilt for the part.

Everything of SPEC that the profile does not list is **absent**: it is not declared, except for
the names SPEC §12 asks to stay declared and fail to compile when used (TLS, below).

## 2. What the profile keeps

| Area | Kept as in SPEC |
|---|---|
| Buffers (§4) | `mutable_buffer`, `const_buffer`, the buffer sequence concepts, `buffer()`, `buffer_size`, `buffer_copy` |
| Sender factories (§8.5) | `async_accept`, `async_connect`, `async_receive`, `async_send`, `async_read`, `async_write`, `async_receive_from`, `async_send_to`, `async_wait` (when the backend can report readiness) |
| Completion signatures (§3.1) | `set_value_t(Values...)`, `set_error_t(error_code)`, `set_stopped_t()` |
| End of stream (§3.3) | `set_value(0)`, never an error |
| Completion | no inline completion: `start()` never completes the operation; the completion runs from the context's `run()` or `poll()` (SPEC D3, the default `STDNET_INLINE_DEPTH` of 0) |
| Cancellation | stop tokens (`set_stopped()`); `close()` and `cancel()` complete pending operations with `operation_canceled` |
| Timers (§6) | `async_resume_after`, `async_resume_at` |
| TAPS (§9) | `transport_properties`, `endpoint`, `preconnection`, `select()` (it is `constexpr`, so the choice of protocol stack is made at compile time and costs no code on the part), `initiate`, `listen`, `connection` over TCP and UDP |
| Context (§5) | `run`, `run_one`, `run_for`, `run_until`, `poll`, `stop`, `restart`, `work_guard`, `outstanding_work` |

## 3. Deviations

### 3.1 Error type

`std::error_code` needs `<system_error>`, which the freestanding libstdc++ of the AVR toolchain
does not ship. Decision:

* Hosted stdnet is unchanged: the error channel carries `std::error_code`.
* The profile defines `net::error_code`, a trivially copyable pair of an `int` and a pointer to a
  constant `error_category` (the same layout and the same `value()`, `category()`, `message()`,
  `operator bool` and comparisons as `std::error_code`), and `net::errc`, an enum of the
  conditions the profile reports (`operation_canceled`, `connection_refused`,
  `connection_reset`, `timed_out`, `address_in_use`, `not_connected`, `message_size`,
  `no_buffer_space`, `host_not_found`, `not_supported`, …).
* `net::error_code` **is** `std::error_code` in hosted builds (an alias), so a program that names
  `net::error_code` and compares with `net::errc` is portable; one that names `std::error_code`
  or `std::errc` is not, and does not compile on the part.
* `message()` returns a `const char*` from a table in flash, and is the only function of the
  type that needs a table: a program that never calls it pays nothing for the messages
  (the table is a separate object that the linker drops).
* `as_expected` (§3.2) is unchanged: it yields `expected<V, net::error_code>` (`<expected>` is
  available on the freestanding library).
* The exception channel is not used: the profile builds with `-fno-exceptions -fno-rtti`, and an
  operation that could throw reports an error instead.

### 3.2 No heap

* Operation states live in the caller's storage (the state of `connect`ed senders is an object of
  compile-time size, as in any `std::execution` program): a whole server can sit in static
  storage and its RAM use is known at link time.
* A context has **compile-time capacities**: `io_context<Sockets, Timers>` (the capacities are
  template arguments; the type alias `net::io_context` names the part's default). Opening more
  sockets than the capacity fails with `no_buffer_space`; starting more timers than the capacity
  completes with `no_buffer_space`.
* No `std::function`, no `shared_ptr`, no allocation in a sender, in `run()` or in a completion.
* The profile has no `resolve_results<P>` (a `vector`): resolution returns a fixed-capacity
  sequence (§3.5).
* Allocation-dependent hosted features are **absent**: the `task` coroutine type (§3.7) without a
  frame allocator, `async_resolve` of a host name on parts without DNS.

### 3.3 Concurrency

The profile is **one thread plus interrupts**.

* `run()` is called from one thread (the main loop). `io_context::stop()` may be called from an
  interrupt handler; nothing else on the context may.
* An interrupt handler may do only what the backend documents as ISR-safe: read or write device
  registers and set a flag that the backend reads in `poll()`. It never starts or completes an
  operation. The hand-off from an interrupt to the poll loop is a single-producer,
  single-consumer flag word with the critical sections of the hardware layer (§4): interrupts are
  disabled only around the flag read-modify-write.
* The stop token of an operation may be triggered from an interrupt handler: the token's
  callback only sets a flag, and the operation completes with `set_stopped()` from the next
  `poll()`.
* Consequently `run_for` and `run_until` busy-poll (or sleep in the part's idle mode when the
  backend provides a wake-up source); there is no thread to block.

### 3.4 Time

Timers need a `steady_clock::now()` backed by a hardware timer. The toolchain has no `<chrono>`:
durations come from ETL's `libstd` `chrono` or from a small type of the profile with the same
members. The profile's
`net::steady_clock` has a `duration` of integral ticks with a period chosen by the part's profile
(milliseconds by default, and 1 µs where the timer allows it). Guarantees:

* monotonic, never goes backwards, and does not wrap within the lifetime of a program (a 64-bit
  count assembled from the timer's overflow interrupt, read without tearing);
* a timer completes no earlier than its deadline and, if the main loop polls, within one loop
  iteration of it; no tighter bound is given, since the main loop's latency is the program's.

### 3.5 Name resolution

* IP literals only (`make_address`, `noexcept`) on the smallest parts.
* A DNS client over a UDP socket (`async_resolve` of a host name) on parts that can afford it
  (Cortex-M and ESP32 profiles); it needs a configured server and completes with a fixed-capacity
  `resolve_results` (default 4 endpoints; extra answers are dropped, and the capacity is a
  template argument).
* Zone identifiers and IPv6 are accepted where the backend supports IPv6; the W5500 does not.

### 3.6 Security

TLS is out of reach on 8-bit parts (16 KiB records, the transcript and the certificate do not fit
in 2 to 16 KB of RAM, [TLS.md](TLS.md)). The profile therefore:

* keeps the TLS names declared (`security_parameters`, `tls::stream`, …) so that portable code
  compiles; they fail to compile when used with a TLS engine on a part that has none
  (`STDNET_TLS_ENGINE=none`, SPEC §12);
* makes `security_parameters{}` report `error::not_supported` at run time, never a silent
  fallback to cleartext; only `security_parameters::disabled()` works;
* offers the built-in and the mbedTLS engines on the parts that can host them (Cortex-M with at
  least 24 KiB of RAM per engine, ESP32), over any backend's connection with
  `stdnet_embedded/tls.hpp` (§11).

### 3.7 Coroutines

Optional. `task` and the `await`-style code of the hosted examples need a coroutine frame, so the
profile allows them **only with a user-provided frame allocator** (a `promise_type`
`operator new` that takes the storage from a pool the program owns). Without one the coroutine
header is not included and the profile's examples are written with senders.

### 3.8 Sockets and the backend

A backend implements the socket layer for one network device, behind the same `io_context`:

| Backend | Parts | Stack | Notes |
|---|---|---|---|
| W5500 (SPI) | AVR, Cortex-M, ESP32 | in the chip (8 hardware sockets, TCP and UDP, IPv4) | the part's main loop is a poll loop over the chip's interrupt register, the role epoll plays on Linux |
| lwIP (`NO_SYS=1`, raw API) | Cortex-M, ESP32 | on the part | callbacks of the raw API are turned into flags for `poll()` |
| BSD sockets of the SDK (lwIP sockets) | ESP32 (ESP-IDF) | on the part | the closest to hosted stdnet: the poll reactor over `select`/`poll` |

The number of simultaneously open sockets is the backend's (8 on the W5500). The `socket` option
set is reduced to what the backend can honour: `reuse_address`, `keep_alive`,
`ip::tcp_no_delay` and the buffer sizes where they exist; an option the backend does not offer
reports `not_supported`.

## 4. The hardware layer and the choice of ETL (#7)

Evaluated on [ETL](https://github.com/ambroise-leclerc/ETL) at `a104633` (2026-07-22), with
avr-gcc 14.2 from the modern-avr toolchain, the one ETL's CI uses.

**Decision.** The embedded kernel builds on the toolchain's **freestanding libstdc++**
(`<concepts>`, `<coroutine>`, `<expected>`, `<optional>`, `<variant>`, `<span>`; not `<system_error>`,
hence §3.1; nor `<chrono>`, `<cstring>`, `<string>` or `<vector>`, checked with the toolchain of the
`avr` CI job). ETL provides the **hardware layer**; `ETLSTD` stays a fallback for older toolchains
and is not a dependency of the profile.

| ETL part | Use in the profile |
|---|---|
| `ioports.h`, `ETLDevice.h`, `architecture/*` | compile-time pins for the W5500 chip select, interrupt and reset (`sbi`/`cbi`, no run-time cost) |
| `Interrupts::disable/saveStatus/restoreStatus` (AVR) | the critical sections of §3.3 |
| `libstd` `chrono` with `Device::McuFrequency`, `this_thread::sleep_for` | durations, and the cycle-accurate delays of the W5500 reset |
| `CircularBuffer` | fixed-capacity queues of the context |
| Mock device and Catch2 host tests | host tests of the embedded context against a mocked W5500 |
| `cmake/avr-gcc-toolchain.cmake` and the CI | the AVR job of #8 |
| `FreeStore` | an optional pool for coroutine frames on larger parts |

**To contribute to ETL** (issues to open there; none blocks the spike, which can carry a minimal
SPI and timer of its own):

* an SPI driver (required by the W5500 and the ENC28J60);
* a hardware timer and tick driver (`steady_clock::now()`);
* the devices the profiles target: ATmega1284P, ATmega2560, ATmega4809 and the AVR Dx;
* two defects found while compiling for AVR: `interrupts.h` includes `<map>`, `<list>` and
  `<functional>` unconditionally and defines `MOCK` unconditionally, so a second `etl::Interrupts`
  (the mock) is defined next to the AVR one; `uart.h` contains `if defined (__Mock_Mock__)`
  without the `#`, so the mock UART is included unconditionally and the build fails.

## 5. Parts and profiles

| Profile | Issue | Parts | Network | TLS |
|---|---|---|---|---|
| classic megaAVR (§8) | #3 | ATmega328P, 644P, 1284P, 2560 | W5500 over SPI | none |
| megaAVR 0-series and AVR Dx (§9) | #4 | ATmega4809, AVR128DA/DB | W5500 over SPI | none |
| ARM Cortex-M (§10) | #5 | RP2040, RP2350, STM32 | W5500 or lwIP | built-in or mbedTLS |
| ESP32 (§11) | #6 | ESP32, ESP32-C3 | ESP-IDF's lwIP sockets | mbedTLS or built-in |

Each profile issue states the capacities, the flash and RAM budget and the examples it must build.

## 6. Conformance

The profile is conformant when one echo program, written once with only the names of §2 and the
`net::error_code` of §3.1, compiles and passes **against hosted stdnet and against the embedded
context** (on the host, over a mocked device; on the part, in simulation where a simulator
exists). The program lives under `tests/embedded/` and is added with the spike (#1).

The cross-builds and the footprint reports are the CI job `avr` (#8): it builds every
`tests/embedded/avr/*.cpp` for the ATmega328P, 1284P, 2560 and 4809 with the modern-avr GCC 14.2
toolchain, prints flash and RAM per part in the job summary, and fails when an example does not fit
(`python3 tests/embedded/avr/run.py`). Until the kernel exists the only example is `probe.cpp`: the
freestanding facilities of §4 used together and an operation state in static storage, the floor
that the kernel is measured against. Not done yet: running the examples in simavr with a mocked
W5500, and the `arm-none-eabi` and ESP-IDF jobs, which exist for TLS (`embedded`, `esp-idf`) and
join the profile as #5 and #6 start.

## 7. Results of the spike (#1)

A sender kernel (`just`, `then`, `let_value`, `upon_error`, `repeat_until`, a stop token) and a W5500 context were
written on the freestanding libstdc++ (`embedded/`, the kernel is 280 lines), and a TCP echo
server was built with senders and with callbacks on the same W5500 driver for the ATmega328P and the
ATmega2560. Full table and method: [embedded/docs/FOOTPRINT.md](../embedded/docs/FOOTPRINT.md).

| ATmega328P, two connections | Flash | RAM beyond the buffers | Stack (estimate) |
|---|---|---|---|
| callbacks | 1668 B | 21 B | 70 B |
| senders | 3640 B | 305 B | 81 B |

* **The profile is viable**: the sender vocabulary of §2 runs on 8-bit AVR with no heap, no exceptions
  and no recursion, for 2 KB of flash and about 140 bytes of operation state per connection.
* **No stdexec**: it does not build for AVR; the dedicated kernel with the same member protocol is the
  path, and the error channel is a one-byte `errc` (§3.1), which `as_expected`-style code can use unchanged.
* **Operation-state size is the number to lower** for the smallest part (levers in the footprint
  report); on the ATmega328P the profile states the number of connections as a template argument.
* **Not yet verified on hardware**: the echo servers ran against a W5500 model on the host; running
  them on an ATmega328P with a W5500 module (or in simavr) is the first step of #3.

Still open for the profiles: whether `std::execution` itself can replace the small kernel on the
freestanding library, and the cost of `net::error_code` against the bare enum (§3.1).

## 8. The classic megaAVR profile (#3)

ATmega328P, 644P, 1284P and 2560 with a W5500. What exists (`embedded/`, tested on the host against the W5500
model, cross-built for AVR by the `avr` job):

| Part of §2 | In the profile | Where |
|---|---|---|
| `async_accept`, `async_receive`, `async_send`, close | TCP server side, one socket per connection | `w5500.hpp` |
| `async_connect` | TCP client: `errc::timed_out` when the chip gave up, `errc::connection_refused` on a reset | `w5500.hpp` |
| `async_receive_from`, `async_send_to` | UDP, the datagram's source in `datagram`, a timeout in ticks, `errc::message_size` over 2 KiB | `w5500.hpp` |
| timers | `async_wait(ctx, ticks)` on the context's 16-bit tick counter, advanced by `tick()` from a timer interrupt (Timer1, 1 ms, in `examples/avr/board.hpp`) or by `advance()` from the loop; wrap-around safe for intervals under 32768 ticks | `w5500.hpp` |
| name resolution (§3.5) | an A query over one UDP socket: `dns::build_query`, `dns::parse_answer` (compressed names, CNAME chains, NXDOMAIN) and the sender `dns::async_resolve`, which drops answers to other queries | `dns.hpp` |

Differences from the hosted names, all of §3: addresses are four bytes and ports integers, a socket is
chosen by its number (0 to 7), a connection is its socket, the error is `errc`. The number of
connections is the number of operation states the program builds; the W5500's eight sockets are the
limit, and on the ATmega328P two to four connections fit in its 2 KiB of RAM (footprint table in the
`avr` job's summary and in [embedded/docs/FOOTPRINT.md](../embedded/docs/FOOTPRINT.md)).

Examples: the echo server (§7), `http_status.hpp` (a status page, two connections) and `http_client.hpp`
(resolve, connect, GET, close, wait, repeat). Device support is the SPI pins of `board.hpp` for the four
parts; ETL's device layer (§4) is not used by the examples yet. **Not run on a W5500 module**, only against
the model written from the datasheet: the retransmission timeout, the PHY link and ARP failures are the
chip's, and the first run on hardware is still to do.

Measured with the modern-avr GCC 14.2 build of `embedded/tools/footprint.py` (`-Os`, flash = `.text` +
`.data`, RAM = `.bss`, which holds the operation states and the buffers; the ATmega328P column is the
tight one):

| Example (ATmega328P) | Flash | RAM | Stack (estimate) |
|---|---|---|---|
| echo server, senders, 2 connections | 3656 B (11.2%) | 435 B (21.2%) | 81 B |
| status page, 2 connections (2 x (64 + 128) B of buffers) | 4062 B (12.4%) | 659 B (32.2%) | 89 B |
| client: DNS, connect, GET (one 128 B buffer) | 7926 B (24.2%) | 467 B (22.8%) | 228 B |

The client is the largest because each of its steps is another instantiation of the kernel's templates; it
still leaves three quarters of the ATmega328P's flash. The same programs on the 1284P and 2560 differ by under
2% in flash.

## 9. megaAVR 0-series and AVR Dx (#4)

The W5500 context, the kernel, the DNS client and the examples of §8 are used unchanged; only the board
layer differs (`embedded/examples/avr/board_xmega.hpp`): SPI0 on PA4/PA5/PA6 with PA7 as chip select, the
16 MHz system clock (a CCP-protected write: the 0-series switches its prescaler off, the Dx select the 16 MHz
high-frequency oscillator), and a 1 ms tick on TCB0. The 0-series and the Dx share the peripheral names but not
every constant (`TCB_CLKSEL_CLKDIV2_gc` against `TCB_CLKSEL_DIV2_gc`), which the layer hides behind the part test.

Built and sized by the `avr` job for the **ATmega4809** and the **AVR128DA48** with the modern-avr GCC 14.2
(the `avrxmega3` and `avrxmega4` multilibs):

| Example | ATmega4809 flash / RAM | AVR128DA48 flash / RAM |
|---|---|---|
| echo server, senders | 3672 B (7.5%) / 435 B (7.1%) | 3772 B (2.9%) / 435 B (2.7%) |
| status page | 4102 B (8.3%) / 659 B (10.7%) | 4210 B (3.2%) / 659 B (4.0%) |
| client with DNS | 7884 B (16.0%) / 467 B (7.6%) | 7992 B (6.1%) / 467 B (2.9%) |

**Coroutines** (`tests/embedded/avr/coroutine.cpp`): a task whose frame comes from a static pool through the
promise's `operator new` (a full pool gives an empty handle through
`get_return_object_on_allocation_failure`, no exception), suspended on an event that the loop fires, costs 524 B
of flash and 102 B of RAM (two 48-byte frames) on the ATmega4809 and 614 B and 102 B on the AVR128DA48. They fit
easily on these parts; what they cost is the frame size, which the compiler fixes per coroutine and the pool must be
sized for.

Not done: running on a 4809 or a Dx with a W5500 module (the register names are those of the headers the
toolchain compiles; the clock, SPI and TCB0 setup is untested on silicon), and ETL's device definitions for
these parts, which do not exist there (§4).

## 10. ARM Cortex-M: RP2040 and RP2350 (#5)

**Does stdexec build for a Cortex-M?** No, not as is. Arm GNU Toolchain 14.3.rel1 (GCC 14.3, newlib, no
threads), the stdexec commit pinned in `CMakeLists.txt`, `-std=c++23 -Os -fno-exceptions -fno-rtti`, for
`cortex-m0plus` and `cortex-m33`: a program that only connects and starts a `just | then` sender
(`tests/embedded/probes/stdexec-cortex-m.cpp`, no `sync_wait`, no thread pool) already stops on
`std::atomic<T*>::wait` and `notify_one` in `stdexec/__detail/__atomic_intrusive_queue.hpp` (the `run_loop`
that `execution.hpp` pulls in), absent from this libstdc++ without a thread model; with `sync_wait` and the
thread pool it also stops on `std::mutex` and `std::condition_variable`. The hosted senders, which are
stdexec's, cannot be reused by shimming a header; the dedicated kernel of §7 is the path on Cortex-M too, and
what is shared with the AVR profiles is the whole of it: the kernel, the W5500 context, the DNS client and the
examples. Revisit when stdexec offers a configuration without `run_loop` and the atomics' wait (a feature
request to make upstream).

**Two backends**, both in `embedded/` and both built by the `pico-sdk` CI job
(`tests/embedded/pico-net/`, pico-sdk 2.3.1) for the Pico, Pico 2 and Pico W:

| Backend | Context | Example | Flash | RAM (static) |
|---|---|---|---|---|
| W5500 over SPI0 | `w5500::context` unchanged, with a `pico_spi` (pico-sdk `spi0`, 20 MHz) as the driver's `Spi` | `echo_sender.hpp`, the program of §7 | 13.9 KB | 2.0 KB |
| lwIP raw API (`NO_SYS=1`) | `lwip_backend::context` (`lwip.hpp`): the callbacks record, `poll()` completes | `echo_lwip.hpp` on a Pico W, through `pico_cyw43_arch_lwip_poll` | 297 KB (the CYW43 firmware is about 230 KB of it) | 32.5 KB |

The lwIP context has the same members as the W5500 one (`async_accept` on a `listener`, `async_receive`,
`async_send`, `async_close`, `async_connect`, `async_wait`) and the same completion signatures; a program's
composition does not change, only the context and the connection objects. The main loop is
`cyw43_arch_poll(); ctx.poll();`. The two contexts share their list-and-poll shape by copy; a common base is the
next refactor, once a third backend asks for it.

TLS on these parts is the built-in engine (§7 of TLS.md: the handshake on core 1 of the RP2040) or mbedTLS,
over a connection of either backend with the TLS stream of §11 (`stdnet_embedded/tls.hpp`, whose backend calls
match `lwip.hpp` and `w5500.hpp`; tested on the host against the W5500 model, not against lwIP).
**Not run on hardware**: the images are built, not flashed; the lwIP backend has no host test (its callbacks
need lwIP), so what it has beyond compiling against lwIP 2.2 is reading. STM32 with lwIP over Ethernet: not
started. Throughput and latency figures: not measured.

## 11. ESP32 (#6)

ESP-IDF runs lwIP's BSD sockets on FreeRTOS, so the profile has two routes on it, and the build of each is
checked by the CI job `esp-idf-net` for the `esp32` (Xtensa) and `esp32c3` (RISC-V) targets.

**The embedded kernel over non-blocking sockets** (`embedded/include/stdnet_embedded/bsd.hpp`): the sender
vocabulary of §8 and §10 (`async_accept` on a `listener`, `async_receive`, `async_send`, `async_close`,
`async_connect`, `async_wait`), where each pending operation tries its system call during `poll()` and
completes when the call did not answer `EAGAIN`. No `select`, no thread, no allocation; the main task
loops `if (ctx.poll() == 0) vTaskDelay(1);` so that the idle task runs. The same header builds on
Linux and macOS, and `embedded/test/bsd_test.cpp` runs it against real loopback sockets under the sanitizers
(echo with two clients and a close, a status page, `async_connect` with the connection refused,
end of stream, timers). `embedded/examples/http_status_bsd.hpp` is the status page of §8 over it;
`tests/embedded/esp-idf-net/` is the ESP-IDF application (Wi-Fi station, then the page on port 80).

**The hosted stdnet** (`include/stdnet`, `STDNET_BACKEND=poll`, stdexec at the pinned commit) builds and **runs**
with ESP-IDF 5.5 (GCC 14.4) on the esp32 and the esp32c3. `tests/embedded/esp-idf-hosted/` is an application that
echoes a message over lwIP's loopback interface with `async_accept`, `async_connect`, `async_write` and `async_read`,
waits on a timer and schedules a sender from another thread, with the `io_context` run by a `std::thread` (a FreeRTOS
task under ESP-IDF's pthread layer); the CI job `esp-idf-net` runs it under Espressif's QEMU. What it took, in the
order it broke:

1. `<poll.h>` does not exist in ESP-IDF; `<sys/poll.h>` does (a `poll()` written over the VFS `select()`, so that it
   sees sockets and eventfds alike): fixed in `detail/platform.hpp`.
2. The library throws `std::system_error`: the application needs `CONFIG_COMPILER_CXX_EXCEPTIONS=y` (off by default in
   ESP-IDF, and it costs flash and RAM); this is why the embedded profile of §3.1 reports errors as values.
3. stdexec, `<atomic>`, `<mutex>` and the thread pieces compile on Xtensa and RISC-V (FreeRTOS provides the pthread
   layer), unlike on bare-metal Cortex-M (§10).
4. The reactor's wake-up fell back to `pipe()`, which ESP-IDF does not have: `io_context.hpp` now uses ESP-IDF's
   `eventfd` (registering its VFS driver, with ESP-IDF's default of 5 eventfds, unless the application did; one per
   `io_context`). That eventfd reads exactly 8 bytes and never answers `EAGAIN`, so the drain reads once.
5. lwIP's `sendmsg()` refuses `MSG_NOSIGNAL` with `EOPNOTSUPP` (ESP-IDF defines the macro, and has no `SIGPIPE`):
   `send_flags` is 0 there.
6. stdexec's `inplace_stop_source::request_stop()` calls `std::this_thread::get_id()`, and ESP-IDF's `pthread_self()`
   aborts on a task that pthread did not create, as `app_main`'s: **run stdnet on a `std::thread`**, not on the main
   task (the program does), with a pthread stack larger than ESP-IDF's default 3 KiB
   (`CONFIG_PTHREAD_TASK_STACK_SIZE_DEFAULT=16384` in its `sdkconfig.defaults`).

**Which route on ESP32.** The same program (echo and timer over loopback) is also written with the embedded kernel
(`main/kernel.cpp`, `STDNET_ESP_ROUTE=kernel`: no stdexec, no thread, no exception) and built in its own image, so that
the job compares them on the same chip (ESP-IDF 5.5, `-Os`, QEMU):

| esp32 | Flash code | Read-only data | IRAM | Static DRAM | Heap low-water |
|---|---|---|---|---|---|
| Hosted stdnet (stdexec, exceptions, two threads) | 161.6 KB | 99.7 KB | 47.5 KB | 17.3 KB | 246.5 KB |
| Embedded kernel (`bsd.hpp`) | 130.8 KB | 48.5 KB | 46.7 KB | 14.7 KB | 288.0 KB |
| Difference | +30.8 KB | +51.2 KB | +0.7 KB | +2.6 KB | 41.5 KB less free |

(esp32c3: 202.6 KB and 160.7 KB of flash code, 274.3 KB and 317.4 KB of heap low-water.) About 82 KB of flash is the
price of stdexec and the exceptions on this program, and most of the RAM is the stacks of the two threads (the
program's and the `io_context`'s, 16 KiB each): a few percent of a 4 MB part with 320 KB of RAM. **Decision:** on ESP32 both routes are supported. The hosted stdnet is the route for code shared with
hosted targets (the same sources, coroutines, `task`, TAPS); the embedded kernel is the route for the smallest image,
for builds without exceptions, and for code shared with the AVR and Cortex-M profiles. The figures of each image are in
the job summary of `esp-idf-net`.

**TLS behind `security_parameters`.** The third image of the job (`STDNET_ESP_ROUTE=taps`) adds to the hosted program
TLS 1.3 through the TAPS layer: a `listen` with `security_parameters{}.local_identity(...)`, an `initiate` that pins
the server's certificate, a message and `close_notify`, with ESP-IDF's mbedTLS as the engine of the TAPS layer
(`STDNET_TLS_ENGINE_ID=3`, its TLS 1.3 turned on in `sdkconfig.taps`) and the default generator, ESP-IDF's
`getentropy()` over `esp_fill_random()`, the generator of ESP-IDF's own mbedTLS and ESP-TLS. It is truly random only
while an entropy source runs: the Wi-Fi or Bluetooth radio, or the SAR ADC's after `bootloader_random_enable()` in an
application without a radio, which this one calls around its TLS (and which excludes the ADC meanwhile). An application
that uses TLS before its radio is up, or without one, does the same. The image is 408.7 KB of flash code and 139.2 KB of read-only data on
the esp32 (247 KB more than the hosted program: mbedTLS, X.509, PSA), with 76 KB of heap left at its low-water mark;
the handshake of both ends takes 1.3 s on the emulated esp32, 0.95 s on the esp32c3 (software arithmetic under QEMU).

The sockets route's image of the Wi-Fi application (the status page and a WebFront UI) is 544 KB of flash code and
161 KB of read-only data on the esp32, of which 63 KB is WebFront.js. QEMU has no Wi-Fi, so that application is built, not run; the host test and the loopback programs above are
what runs the code.

**TLS over the sockets context** (`embedded/include/stdnet_embedded/tls.hpp`): `tls::stream<Engine, Context,
Connection>` puts a stdnet TLS engine (the built-in one, mbedTLS, OpenSSL on a host) on a connection of any backend, with
the same vocabulary: `async_handshake`, `async_receive` (0 once the peer sent `close_notify`), `async_send` and
`async_close` (`close_notify`, then the socket). The engine is sans-I/O; each operation sends what the engine has to
send, then gives it what the backend receives, until its own condition holds; the backend's senders are found by
argument-dependent lookup (`bsd.hpp`, `lwip.hpp`, `w5500.hpp`), and the engine's output goes out in pieces of at most
2 KiB (the W5500's transmit buffer). A TLS failure completes with `errc::tls_failure` (the engine's `error()` says
which). The peer is authenticated by pinning or a PSK: the trust-verification and identity-challenge senders of the
hosted adaptors are not offered there. `embedded/examples/https_status_bsd.hpp` is the status page over TLS (one
connection, a fresh engine per session). Tests:

* `embedded/test/tls_test.cpp` (CTest `stdnet_embedded_tls_tests`, with the engine of the build: built-in, OpenSSL and
  mbedTLS in their CI jobs): a handshake and an exchange over loopback sockets, a 60 000-byte message, `close_notify`, a
  client that pins another certificate, a handshake stopped by its token, the HTTPS status page, and the stream over
  the W5500 model with a 6000-byte message.
* The CI job `esp-idf` (esp32 and esp32c3 under QEMU, `tests/embedded/esp-idf/`): the HTTPS status page and a client
  stream over lwIP's loopback interface, once per engine. Two built-in engines of the default limits (75 KiB each) do not
  fit beside lwIP in the esp32's heap regions, so that test uses 4 KiB records (`basic_builtin_engine<4096, 4096>`).
  Handshake on the emulated esp32: 78 ms with the built-in engine, about 1 s with ESP-IDF's mbedTLS (software
  arithmetic under QEMU; a board's figures are #54's).

**A WebFront UI served by the part.** [WebFront](https://github.com/ambroise-leclerc/WebFront) serves a browser UI from
a C++ program over a WebSocket and a binary bridge (its ADR-003): the page calls C++ functions with
`webFront.cppFunction(name)(args...)`, which return Promises, and C++ calls the page's functions. On a part, two headers
of the profile play WebFront's C++ side:

* `stdnet_embedded/websocket.hpp`: the server side of RFC 6455 over a byte stream of any backend (`plain_stream` over
  a connection of `bsd.hpp`, `lwip.hpp` or `w5500.hpp`, or `secure_stream` over the TLS stream above, for `wss://`).
  `async_read_request` reads the HTTP request of a connection and tells a WebSocket upgrade from another GET, which
  the program answers with `async_write` (a page, a script). `async_upgrade` answers 101 with `Sec-WebSocket-Accept`
  (SHA-1 and base64, a few hundred bytes of code) and the protocol both ends name. `async_receive` gives whole
  messages, fragmented or not, up to the connection's capacity; it answers a ping with a pong and a close with a close,
  then gives 0. `async_send` sends a message in one frame. A frame that breaks the protocol (unmasked, reserved bits,
  a fragmented control frame, a reserved opcode, a close frame with a one-byte or reserved status) closes with 1002, a
  text message or a close reason that is not UTF-8 with 1007, a message over the capacity with 1009 (lengths are
  checked without sums that could wrap). `async_close` closes the transport even when its close frame cannot be
  written, so that a peer that vanished does not keep a connection busy. An empty message completes the receive with 0 like the end of the connection, which
  `closed()` tells apart. One receive at a time (the message stays in the connection's buffer until the next one),
  beside any number of sends and a close: one operation writes at a time, so that frames never interleave. No
  allocation: the buffers (a request or a frame header plus the capacity, and a message of the capacity) are in the
  connection.
* `stdnet_embedded/webfront.hpp`: the bridge's subset a part needs.
  * The page's handshake is answered with the acknowledgement, which carries the part's endianness.
  * The page's calls carry a name and up to eight arguments that are booleans, numbers, strings or absent. The
    function's result is one such value or none, or an exception with its code: `webfront.notFound` for an unknown
    name, `webfront.malformed` for an argument outside the subset, or the function's own code.
  * The part calls the page with call id 0, the calls the page does not answer.
  * Tuples, typed arrays, lists, streams and DOM batches are outside the subset.

  The functions are a table of `{name, function, context}`. The argument strings are views of the received message,
  valid while the function runs.

`embedded/examples/webfront_bsd.hpp` puts them together on BSD sockets. On one port, `GET /` answers the page,
`GET /WebFront.js` answers the bridge's script (embedded in the image), and the WebSocket is answered by the peer.
`notify(name, args...)` calls a function of every linked page. The example handles three connections at a time,
because a browser keeps the WebSocket open while it loads the page's other files.

It is tested at three levels:

* `embedded/test/websocket_test.cpp` (CTest `stdnet_embedded_websocket_tests`): a client written frame by frame
  checks the RFC's accept key, the protocol, masking, an empty message, a message in three frames with a ping between
  two of them, a 16-bit length split across two TCP writes, the close handshake, the errors 1002, 1007 and 1009 (malformed close frames, a
  surrogate in a text message, a 64-bit length near 2^32 after a fragment), the page, the script and 404, and a
  single connection that serves again after clients that reset their connection. For the bridge it checks the handshake, the calls and their exceptions, a call with id 0 (not answered), and a
  call of the part to the page.
* `embedded/test/webfront_peer.mjs` (CTest `stdnet_embedded_webfront_node`, when `STDNET_WEBFRONT_JS` names WebFront's
  `js/core/WebFront.js`; the CI job `linux-gcc14` fetches it at a pinned commit) runs the **real WebFront.js** in
  Node 22 against `embedded/test/webfront_demo.cpp`. It checks numbers, strings of 8 and 16-bit lengths, booleans,
  null, a void function, the exceptions, twenty calls at once, and `tick(n)` pushed by the part. A wss variant
  (`tls_test.cpp`) runs the WebSocket over the TLS stream.
* The CI job `esp-idf-net` runs, under QEMU, a fourth image (`STDNET_ESP_ROUTE=webfront`): the kernel program with
  the peer, which a client over loopback drives through the upgrade, the bridge's handshake, a call and a push. On
  the esp32 it is 49.4 KB of flash code, 3.5 KB of read-only data and 12.7 KB of static RAM more than the kernel
  image (two connections of 1 KiB messages). The Wi-Fi application (`tests/embedded/esp-idf-net/`) serves the
  WebFront UI on port 80, with `WebFront.js` from `STDNET_WEBFRONT_JS`, and the status page on port 8080.

Not run on a board, like the rest of this section.
