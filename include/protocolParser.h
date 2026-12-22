#pragma once
#include <cstddef>
#include <cstdint>
#include <vector>
#include "packet_ingester.h"

enum class status {
    FINE ,
    SKIPPED,
    MALFORMED
};

struct parsedPacket {
    uint32_t timestamp = 0;
    uint32_t timestamp_points = 0;
    uint32_t sourceIP=0;
    uint32_t destinationIP=0;

    uint16_t sourcePort=0;
    uint16_t destinationPort =0;

    uint8_t protocolNumber=0;
    uint8_t tcpFlag=0;

    std::size_t payloadStart = 0;
    std:: size_t payloadSize = 0;

};

class protocolParser {
    public:

    status parsePacket(const packet &obj , parsedPacket &p);
   private:

  static  uint16_t bigEndian16(const std::vector<uint8_t> &data , std:: size_t offset);
   static uint32_t bigEndian32(const std::vector<uint8_t> &data , std:: size_t offset);

};

// //
// // Created by Ibraheem on 12/15/2026.
// //
// #ifndef MINI_IDS_PROTOCOLPARSER_H
// #define MINI_IDS_PROTOCOLPARSER_H
//
// #endif //MINI_IDS_PROTOCOLPARSER_H
