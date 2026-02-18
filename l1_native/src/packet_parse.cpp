#include <l1_native/packet_parse.hpp>
#include <algorithm>
#include <cstring>
#include <cstdio>

namespace l1_native {

static inline uint32_t read_u8(const unsigned char* p) { return p[0]; }
static inline uint32_t read_u16_be(const unsigned char* p) {
    return (static_cast<uint32_t>(p[0]) << 8) | static_cast<uint32_t>(p[1]);
}
static inline uint32_t read_u32_be(const unsigned char* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16)
         | (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

bool parse_packet(const unsigned char* raw, std::size_t len, double ts,
                  FlowKey* out_key, PacketInfo* out_info) noexcept {
    if (!raw || len < 14 || !out_key || !out_info) return false;
    std::size_t off = 14;
    uint32_t eth_type = read_u16_be(raw + 12);
    if (eth_type == 0x8100 && len >= 18) {
        off = 18;
        if (off + 2 <= len) eth_type = read_u16_be(raw + 16);
    }
    if (eth_type != 0x0800 || len < off + 20) {
        static int non_ipv4_count = 0;
        if (++non_ipv4_count <= 10) {
            std::fprintf(stderr, "[L1 DEBUG parse] Rejecting packet: eth_type=0x%04x, len=%zu (not IPv4 or too short)\n",
                        eth_type, len);
        }
        return false;
    }
    unsigned char ihl = static_cast<unsigned char>((raw[off] & 0x0F) * 4);
    if (len < off + ihl) return false;
    uint8_t protocol = static_cast<uint8_t>(read_u8(raw + off + 9));
    uint32_t src_ip = read_u32_be(raw + off + 12);
    uint32_t dst_ip = read_u32_be(raw + off + 16);
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint8_t tcp_flags = 0;
    if (protocol == 6 && len >= off + ihl + 20) {
        const unsigned char* tcp = raw + off + ihl;
        src_port = static_cast<uint16_t>(read_u16_be(tcp));
        dst_port = static_cast<uint16_t>(read_u16_be(tcp + 2));
        tcp_flags = static_cast<uint8_t>(read_u8(tcp + 13));
    } else if (protocol == 17 && len >= off + ihl + 8) {
        const unsigned char* udp = raw + off + ihl;
        src_port = static_cast<uint16_t>(read_u16_be(udp));
        dst_port = static_cast<uint16_t>(read_u16_be(udp + 2));
    }
    out_key->src_ip = src_ip;
    out_key->dst_ip = dst_ip;
    out_key->src_port = src_port;
    out_key->dst_port = dst_port;
    out_key->proto = protocol;
    std::memset(out_key->_pad, 0, sizeof(out_key->_pad));
    out_info->ts = ts;
    out_info->size = static_cast<uint32_t>(len);
    out_info->protocol = protocol;
    out_info->src_ip = src_ip;
    out_info->dst_ip = dst_ip;
    out_info->src_port = src_port;
    out_info->dst_port = dst_port;
    out_info->tcp_flags = tcp_flags;
    std::memset(out_info->_pad, 0, sizeof(out_info->_pad));
    return true;
}

} // namespace l1_native
