// A W5500 model behind the SPI interface of the driver (#1): the registers, the socket state
// machine and the 2 KiB rings that a TCP echo server touches, with hooks that play the network.
// Host only. It is what stands in for the chip where there is no hardware and no simavr.
#pragma once

#include <cstdint>
#include <cstring>
#include <string>

class mock_w5500 {
public:
    static constexpr int sockets = 8;
    static constexpr int ring = 2048;

    mock_w5500() {
        std::memset(common_, 0, sizeof common_);
        std::memset(sock_, 0, sizeof sock_);
        for (auto& s : sock_) put16(s, 0x20, ring); // Sn_TX_FSR at reset
        common_[0x39] = 0x04;                       // VERSIONR
    }

    // ---- the SPI interface of the driver
    void select() { phase_ = 0; }
    void deselect() { phase_ = 0; }
    std::uint8_t transfer(std::uint8_t b) {
        if (phase_ == 0) { addr_ = static_cast<std::uint16_t>(b << 8); ++phase_; return 0; }
        if (phase_ == 1) { addr_ |= b; ++phase_; return 0; }
        if (phase_ == 2) { block_ = b >> 3; write_ = b & 0x04; ++phase_; return 0; }
        return write_ ? (store(block_, addr_++, b), 0) : load(block_, addr_++);
    }

    // ---- the network side (hooks for the tests)
    void connect_client(int id) { sock_[id][0x03] = 0x17; }                         // SYN, handshake: ESTABLISHED
    void client_send(int id, const std::string& s) {                                 // data arrives
        for (char c : s) rx_[id][rx_wr_[id]++ & (ring - 1)] = static_cast<std::uint8_t>(c);
        put16(sock_[id], 0x26, static_cast<std::uint16_t>(rx_wr_[id] - get16(sock_[id], 0x28)));
    }
    void client_reset(int id) { sock_[id][0x03] = 0x00; reset(id); }                          // RST: the socket is closed
    void stall_tx(int id) { put16(sock_[id], 0x20, 0); }                             // the peer's window is full
    void client_close(int id) { sock_[id][0x03] = 0x1C; }                            // FIN: CLOSE_WAIT
    std::string client_receive(int id) { std::string r = std::move(sent_[id]); sent_[id].clear(); return r; }
    std::uint8_t status(int id) const { return sock_[id][0x03]; }
    std::uint16_t port(int id) const { return get16(sock_[id], 0x04); }

private:
    static std::uint16_t get16(const std::uint8_t* r, int o) { return static_cast<std::uint16_t>(r[o] << 8 | r[o + 1]); }
    static void put16(std::uint8_t* r, int o, std::uint16_t v) { r[o] = static_cast<std::uint8_t>(v >> 8); r[o + 1] = static_cast<std::uint8_t>(v); }

    std::uint8_t load(int block, std::uint16_t a) {
        if (block == 0) return a < sizeof common_ ? common_[a] : 0;
        const int id = (block - 1) / 4, kind = (block - 1) % 4;
        if (id >= sockets) return 0;
        if (kind == 0) return a < 0x30 ? sock_[id][a] : 0;
        if (kind == 2) return rx_[id][a & (ring - 1)];
        return 0;
    }
    void store(int block, std::uint16_t a, std::uint8_t v) {
        if (block == 0) { if (a < sizeof common_) common_[a] = a == 0 ? static_cast<std::uint8_t>(v & 0x7F) : v; return; }
        const int id = (block - 1) / 4, kind = (block - 1) % 4;
        if (id >= sockets) return;
        if (kind == 1) { tx_[id][a & (ring - 1)] = v; return; }
        if (kind != 0 || a >= 0x30) return;
        sock_[id][a] = v;
        if (a == 0x01) command(id, v);
    }
    void command(int id, std::uint8_t cmd) {
        std::uint8_t* s = sock_[id];
        switch (cmd) {
        case 0x01: s[0x03] = (s[0x00] & 0x0F) == 1 ? 0x13 : 0x00; break;          // OPEN
        case 0x02: if (s[0x03] == 0x13) s[0x03] = 0x14; break;                    // LISTEN
        case 0x08: case 0x10: s[0x03] = 0x00; reset(id); break;                   // DISCON, CLOSE
        case 0x20: {                                                              // SEND
            const std::uint16_t wr = get16(s, 0x24);
            for (std::uint16_t p = tx_rd_[id]; p != wr; ++p) sent_[id] += static_cast<char>(tx_[id][p & (ring - 1)]);
            tx_rd_[id] = wr;
            put16(s, 0x22, wr); // Sn_TX_RD follows once the data is out
            break;
        }
        case 0x40: put16(s, 0x26, static_cast<std::uint16_t>(rx_wr_[id] - get16(s, 0x28))); break; // RECV
        default: break;
        }
        s[0x01] = 0; // the chip clears CR once the command is taken
    }
    void reset(int id) {
        std::uint8_t* s = sock_[id];
        std::uint8_t keep[2] = {s[0x04], s[0x05]};
        std::memset(s, 0, 0x30);
        s[0x04] = keep[0]; s[0x05] = keep[1];
        put16(s, 0x20, ring);
        rx_wr_[id] = 0; tx_rd_[id] = 0;
    }

    std::uint8_t common_[0x40];
    std::uint8_t sock_[sockets][0x30];
    std::uint8_t tx_[sockets][ring];
    std::uint8_t rx_[sockets][ring];
    std::uint16_t rx_wr_[sockets] = {};
    std::uint16_t tx_rd_[sockets] = {};
    std::string sent_[sockets];
    int phase_ = 0;
    std::uint16_t addr_ = 0;
    int block_ = 0;
    bool write_ = false;
};
