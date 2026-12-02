# Footprint of the embedded spike (#1)

The spike builds the smallest end-to-end program that tells whether a sender-based `<network>` is
viable on 8-bit AVR: a TCP echo server on a WIZnet W5500, written twice on the same W5500 driver, once
with senders and once the way embedded Ethernet libraries are written (a status loop and event
handlers). It decides the go / no-go of the profiles of [EMBEDDED.md](../../docs/EMBEDDED.md).

## What was built

* `include/stdnet_embedded/kernel.hpp`: the sender kernel on the toolchain's freestanding libstdc++:
  `just`, `then`, `let_value`, `upon_error`, `repeat_until`, `connect` / `start` with the C++26 member protocol
  (`set_value`, `set_error`, `set_stopped`), a single-threaded stop token whose `request_stop` is safe
  in an interrupt handler, a one-byte `errc` on the error channel. Operation states are not movable,
  trivially destructible, in the caller's storage. No allocation, no exceptions.
* `include/stdnet_embedded/w5500.hpp`: the register layer (SPI frames, the 2 KiB rings with their wrap,
  socket commands) shared by both versions, and the sender context: `poll()` walks the pending
  operations and completes the ready ones, as epoll does on Linux. `async_accept`, `async_receive`,
  `async_send` have stdnet's completion signatures (`set_value(n)`, end of stream as `set_value(0)`,
  `set_error`, `set_stopped`).
* `examples/echo_sender.hpp` and `examples/echo_callback.hpp`: the two echo servers, two connections each
  (sockets 0 and 1), 64-byte buffers; `examples/avr/` is the SPI board layer and the `main`.
* `test/`: a model of the W5500 (registers, socket state machine, rings) and host tests of the kernel
  and of both servers: several connections, rings wrapped several times, the peer closing and a new
  client being served, a stop request completing a pending accept. They run in the CMake test
  `stdnet_embedded_tests`.

The echo server with senders:

```cpp
auto echo = async_receive(ctx, id, buf, 64)
          | let_value([&](uint16_t n) {
                return async_send(ctx, id, buf, n) | upon_error([](errc) { return uint16_t{0}; }); })
          | repeat_until([](uint16_t n) { return n == 0; });
return async_accept(ctx, id, 7)
     | let_value([echo] { return echo; })
     | let_value([&] { return async_close(ctx, id); })
     | repeat_until([] { return false; });
```

## Results

GCC 14.2 (modern-avr), `-Os -fno-exceptions -fno-rtti -fno-threadsafe-statics`,
`python3 embedded/tools/footprint.py` (the CI job `avr` runs it and fails when a build does not fit).
Both versions hold 2 x 64 bytes of buffers, which the "without the buffers" column leaves out. The stack is a
static estimate from GCC's call graph (`-fcallgraph-info=su`, a return address added per call; the calls
through the context's pointers reach every `ready` and `complete`), not a measurement.

| Part | Version | Flash (.text + .data) | RAM (.bss) | RAM without the buffers | Application object | Stack (worst case) |
|---|---|---|---|---|---|---|
| atmega328p | senders | 3462 B (10.6%) | 421 B (20.6%) | 293 B | 404 B | 80 B |
| atmega328p | callbacks | 1668 B (5.1%) | 149 B (7.3%) | 21 B | 132 B | 70 B |
| atmega2560 | senders | 3632 B (1.4%) | 421 B (5.1%) | 293 B | 404 B | 92 B |
| atmega2560 | callbacks | 1810 B (0.7%) | 149 B (1.8%) | 21 B | 132 B | 84 B |

atmega328p: senders cost +1794 B of flash (2.08x), +272 B of RAM beyond the buffers, +10 B of stack.

atmega2560: senders cost +1822 B of flash (2.01x), +272 B of RAM beyond the buffers, +8 B of stack.

## What it shows

* **Flash**: the senders cost about 1.8 KB more, twice the callback version, 10.5% of an ATmega328P's flash.
  The kernel itself is small (the toolchain probe of #8 is 362 bytes); the bytes are the instantiations of
  the operation states and receivers of the pipeline, one set per distinct pipeline.
* **RAM**: about 135 bytes of operation state per connection, against about 10 bytes of state for the callback
  version. It is the price of the composition: every layer keeps its receiver, its function object and its list
  node, and `repeat_until` keeps a copy of the sender it repeats (here, lambdas and the whole echo
  description). This is the number to lower; the obvious levers are not storing the sender in
  `repeat_until` (reconnect from a constexpr description), sharing the `ctx` and `id` captures, and
  dropping the per-node `ready` pointer by dispatching on the operation kind.
* **Stack**: 70 to 92 bytes, within 10 bytes of the callback version: the sender chain does not recurse
  (`repeat_until` turns synchronous completions into a loop, and the I/O completions come from `poll()`).
* **Behaviour**: the same, checked against the W5500 model. The one difference is on purpose: the callback
  version spins when the transmit buffer is full, the sender version waits without blocking the loop.

## What it does not show

* It was **not run on an ATmega328P with a W5500 module, nor in simavr**: neither is available here, so
  the echo servers run against the W5500 model on the host (with the sanitizers). The model is written from
  the datasheet's register map and ring behaviour; the AVR builds prove the code compiles and fits, not
  that it talks to a real chip. The first thing to do with hardware is to run `examples/avr/main.cpp`
  with each version.
* The PHY link and the retransmission timeout are not handled. A SEND is issued only once the previous one is over (`Sn_TX_RD` has reached `Sn_TX_WR`), the size registers are read until two reads agree, a socket is closed only after its last SEND, and a failed send ends that connection and re-accepts, a socket is shut down with DISCON (the TCP FIN handshake) rather than CLOSE, and a listener that finds its socket closed listens again. The Codex review of the PR found these; the model cannot show the SEND and size-register ones, which come from the datasheet.
* Two connections only; RAM per connection is extrapolated from the difference of two builds.

## Recommendation

* **Go** for the profiles that have the memory: ATmega644/1284P, ATmega2560, megaAVR 0-series and AVR Dx
  (#3, #4), ARM Cortex-M (#5) and ESP32 (#6). On them, 1.8 KB of flash and about 135 bytes per connection
  are small, and the sender vocabulary is the same as hosted stdnet.
* **Go, with a budget, for the ATmega328P**: two connections take 21% of its 2 KB of RAM and the W5500 has
  eight sockets, so a sender server serving all of them would spend about 1 KB of RAM on operation states
  alone. The profile for it states the connection count as a template argument and the state-size levers
  above are done first; if they do not bring the per-connection state under about 50 bytes, the 328P
  profile offers the callback style only, behind the same buffer and error vocabulary.
* The dedicated kernel is the right choice (stdexec does not build for AVR), and it stays under 300 lines.
