// Toolchain probe of the embedded profile (docs/EMBEDDED.md, #8): the freestanding library facilities
// the sender kernel is built on, used together, and an operation state in static storage whose
// completion is delivered by a poll loop. Its footprint is the floor that the kernel is measured
// against; the examples of the profile join it in this directory as they are written (#1, #3 to #6).
#include <array>
#include <concepts>
#include <coroutine>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <variant>

namespace {

enum class errc : std::uint8_t { operation_canceled = 1, no_buffer_space };

template <class R>
concept receiver = requires(R r, std::size_t n) {
    r.set_value(n);
    r.set_error(errc{});
    r.set_stopped();
};

// An operation state of compile-time size, in static storage, with no allocation.
template <receiver R>
class receive_op {
public:
    explicit constexpr receive_op(R r, std::span<std::uint8_t> buf) noexcept : r_(r), buf_(buf) {}
    void start() noexcept { started_ = true; }
    // Called by the poll loop when the device has data.
    void complete(std::span<const std::uint8_t> in) noexcept {
        if (!started_) return;
        started_ = false;
        if (in.size() > buf_.size()) return r_.set_error(errc::no_buffer_space);
        for (std::size_t i = 0; i < in.size(); ++i) buf_[i] = in[i];
        r_.set_value(in.size());
    }
    bool pending() const noexcept { return started_; }

private:
    R r_;
    std::span<std::uint8_t> buf_;
    bool started_ = false;
};

struct sink {
    std::expected<std::size_t, errc>* out;
    void set_value(std::size_t n) noexcept { *out = n; }
    void set_error(errc e) noexcept { *out = std::unexpected(e); }
    void set_stopped() noexcept { *out = std::unexpected(errc::operation_canceled); }
};

static_assert(receiver<sink>);

std::array<std::uint8_t, 16> rx;
std::expected<std::size_t, errc> result = std::unexpected(errc::operation_canceled);
receive_op<sink> op{sink{&result}, rx};

volatile std::uint8_t device_data[4] = {1, 2, 3, 4};

} // namespace

int main() {
    std::variant<std::monostate, std::size_t> state;
    op.start();
    std::uint8_t in[4];
    for (std::size_t i = 0; i < 4; ++i) in[i] = device_data[i];
    while (op.pending()) op.complete(in);
    std::optional<std::size_t> n;
    if (result) n = *result;
    if (n) state = *n;
    return std::holds_alternative<std::size_t>(state) ? static_cast<int>(std::get<std::size_t>(state)) : 1;
}
