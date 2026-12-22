//
// Created by Ibraheem on 12/19/2026.
//
#include <iostream>
#include <cstddef>
#include <cstdint>
#include <vector>
#include "protocolParser.h"
#include <algorithm>
using namespace std;

/**
* static  uint16_t bigEndian16(const std::vector<uint8_t> &data , std:: size_t offset);
   static uint32_t bigEndian32(const std::vector<uint8_t> &data , std:: size_t offset);
 */

uint16_t protocolParser::bigEndian16(const std::vector<uint8_t> &data , std:: size_t offset) {
      uint16_t byte1 = static_cast<uint16_t>(data[offset])<<8;
      uint16_t byte2 = static_cast<uint16_t>(data[offset + 1]);
      uint16_t result = byte1 | byte2;
      return result;
}

uint32_t protocolParser:: bigEndian32(const std::vector<uint8_t> &data , std:: size_t offset) {
    uint32_t byte1 = static_cast<uint32_t>(data[offset])<<24;
    uint32_t byte2 = static_cast<uint32_t>(data[offset + 1])<<16;
    uint32_t byte3 = static_cast<uint32_t>(data[offset + 2])<<8;
    uint32_t byte4 = static_cast<uint32_t>(data[offset + 3]);
     uint32_t result = byte1 | byte2 | byte3 | byte4;
    return result;
}

status protocolParser:: parsePacket(const packet &obj , parsedPacket &p) {
     p  ={};
     p.timestamp = obj.t;
     p.timestamp_points = obj.t_points;
    if (obj.linkT !=1 ){return status:: SKIPPED;}
    if (obj.packetData.size()<14){return status::MALFORMED;}

    uint16_t eType = bigEndian16(obj.packetData,12);
    size_t ipStart = 14;
    if (eType == 0x8100) {
     if (obj.packetData.size()<18){return status::MALFORMED;}

     eType = bigEndian16(obj.packetData,16);
     ipStart=18;
    }

   if (eType!=0x0800){return status::SKIPPED;}

  if (obj.packetData.size()-ipStart<20){return status::MALFORMED ;}
  uint8_t ihl = obj.packetData[ipStart] &0x0F ;
  uint8_t version = obj.packetData[ipStart] >>4;
  size_t headerLengthIP = ihl*4;
  if (version!=4 || headerLengthIP<20 || obj.packetData.size()-ipStart<headerLengthIP){return status::MALFORMED;}

    uint16_t totalLength = bigEndian16(obj.packetData , ipStart+2);
    if (totalLength<headerLengthIP){return status ::MALFORMED;}
   size_t ipAvailable = obj.packetData.size() - ipStart;
   size_t ipEnd = ipStart + min(static_cast<size_t>(totalLength) , ipAvailable);
    if ( (bigEndian16(obj.packetData , ipStart+6)&0x1FFF) !=0){return status::SKIPPED;}  //bitmasking has a diff aura
    p.protocolNumber = obj.packetData[ipStart+9];
   if (p.protocolNumber!=6 && p.protocolNumber!=17){return status::SKIPPED;}

   p.sourceIP = bigEndian32(obj.packetData , ipStart+12);
   p.destinationIP = bigEndian32(obj.packetData , ipStart+16);

   size_t l4Start = ipStart+ headerLengthIP;
 size_t available = ipEnd -l4Start;
 //splitting by tcp/udp , udp here
  if (p.protocolNumber==17) {


   if (available<8){return status::MALFORMED;}
   p.sourcePort = bigEndian16(obj.packetData,l4Start);
   p.destinationPort = bigEndian16(obj.packetData,l4Start+2);
   uint16_t udpLength = bigEndian16(obj.packetData,l4Start+4);
   if (udpLength<8){return status::MALFORMED;}
   size_t udpTotal = min(static_cast<size_t> (udpLength) , available);

   //data start
   p.payloadStart = l4Start+8;
   p.payloadSize = udpTotal-8;
  }

 //tcp heree

  else if (p.protocolNumber==6) {

   if (available<20){return status::MALFORMED;}

    p.sourcePort = bigEndian16(obj.packetData , l4Start);
    p.destinationPort = bigEndian16(obj.packetData , l4Start+2);
    uint8_t dataOffset = obj.packetData[l4Start+12]>>4;
    size_t tcpHeaderLength = dataOffset*4;
    if (tcpHeaderLength<20 || available<tcpHeaderLength){return status::MALFORMED;}
    p.tcpFlag = obj.packetData[l4Start+13];
    p.payloadStart = l4Start + tcpHeaderLength;
    p.payloadSize = available - tcpHeaderLength;

  }


    return status::FINE;
}