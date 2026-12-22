#include <cstdint>
#include <iomanip>
#include <iostream>
#include <string>

#include "packet_ingester.h"
#include "protocolParser.h"

     //this is a gemini generated test code to check my code properly

static std::string ipToString(uint32_t ip) {
    return std::to_string((ip >> 24) & 0xFF) + "." +
           std::to_string((ip >> 16) & 0xFF) + "." +
           std::to_string((ip >>  8) & 0xFF) + "." +
           std::to_string( ip        & 0xFF);
}

int main() {
    const std::string path = "data/test.pcap";

    ingest ing;
    if (!ing.readGH(path)) {
        std::cerr << "Failed to open or read global header: " << path << '\n';
        return 1;
    }

    protocolParser parser;
    packet raw;
    parsedPacket parsed;

    uint64_t frameNum = 0;
    uint64_t fineCount = 0;
    uint64_t skippedCount = 0;
    uint64_t malformedCount = 0;
    uint64_t shown = 0;

    packetState state;
    while ((state = ing.getNextPacket(raw)) == packetState::COMPLETE_PACKET) {
        ++frameNum;
        status s = parser.parsePacket(raw, parsed);

        if (s == status::FINE) {
            ++fineCount;
            if (shown < 10) {
                ++shown;
                std::cout << "Frame " << frameNum << " | "
                          << ipToString(parsed.sourceIP) << ":" << parsed.sourcePort
                          << " -> "
                          << ipToString(parsed.destinationIP) << ":" << parsed.destinationPort
                          << " | proto=" << static_cast<int>(parsed.protocolNumber);

                if (parsed.protocolNumber == 6) {
                    std::cout << " | flags=0x"
                              << std::hex << std::setw(2) << std::setfill('0')
                              << static_cast<int>(parsed.tcpFlag)
                              << std::dec << std::setfill(' ');
                }

                std::cout << " | payload=" << parsed.payloadSize << "B\n";
            }
        } else if (s == status::SKIPPED) {
            ++skippedCount;
        } else {
            ++malformedCount;
        }
    }

    if (state == packetState::FAILED) {
        std::cerr << "Error reading packet after frame " << frameNum << '\n';
        return 1;
    }

    std::cout << "\nTotal frames: " << frameNum
              << " | FINE: " << fineCount
              << " | SKIPPED: " << skippedCount
              << " | MALFORMED: " << malformedCount << '\n';
    return 0;
}

//passed!