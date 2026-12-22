#pragma once

#include <iostream>
#include <string>
#include <cstdint>
#include <vector>
#include <fstream>
using namespace std;

struct globalHeader {
    uint32_t magicNumber;
    uint16_t versionMajor;
    uint16_t versionMinor;
    uint32_t timeOffset;
    uint32_t timeAccuracy;
    uint32_t snapshotLength;
    uint32_t linkType;
};
static_assert(sizeof(globalHeader)==24, " global header must be of 24 bytes");

struct packetHeader {

    uint32_t time;
    uint32_t timePoints;
    uint32_t file_pLength;
    uint32_t pLength;

};
static_assert(sizeof(packetHeader)==16, " packetHeader must be of 16 bytes");
enum class packetState {
    COMPLETE_PACKET ,
    FAILED ,
    CLEAN_END_0PACKET

};
struct packet {
    vector<uint8_t> packetData;
    uint32_t t;
    uint32_t t_points;
    uint32_t packetLength;
    uint32_t linkT;
};

//class ingester :
class ingest {
 public:

    packetState getNextPacket(packet &obj);
    bool readGH(const string &path );
    bool readAllPackets();
    uint64_t getPacketCount() const;
 private :
    bool opened=false;
    uint64_t packetCount=0;

    globalHeader h1;
    packetHeader pH;
    ifstream myFile;

    void printVector(vector<uint8_t> &data);


};