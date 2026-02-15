#include <l1_native/packet_parse.hpp>
#include <iostream>
#include <vector>
#include <iomanip>

using namespace l1_native;

int main() {
    std::vector<unsigned char> pkt(128, 0);
    unsigned char* p = pkt.data();
    
    // Construct IPv4 TCP packet like bench_runner
    p[12] = 0x08; p[13] = 0x00; // EthType
    p[14] = 0x45; // Version + IHL
    p[15] = 0x00; // ToS
    
    // IPs
    p[26] = 192; p[27] = 168; p[28] = 1; p[29] = 1;
    p[30] = 192; p[31] = 168; p[32] = 1; p[33] = 2;
    
    p[23] = 6; // Protocol TCP
    
    // Ports (offset 34)
    p[34] = 0x04; p[35] = 0xD2; // 1234
    p[36] = 0x00; p[37] = 0x50; // 80
    
    std::size_t len = 54;
    double ts = 1.0;
    FlowKey key;
    PacketInfo info;
    
    bool ok = parse_packet(p, len, ts, &key, &info);
    
    if (ok) {
        std::cout << "PASS: Packet parsed.\n";
        std::cout << "Src: " << (int)key.src_ip << "\n";
    } else {
        std::cerr << "FAIL: Packet parse failed.\n";
    }
    
    return 0;
}
