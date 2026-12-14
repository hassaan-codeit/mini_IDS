#include "packet_ingester.h"
#include <iostream>
#include <fstream>
#include <string>
#include <cstdint>
#include <sstream>
#include <iomanip>
#include <vector>
using namespace std;

//class implementation of ingester :

 void  ingest:: printVector(vector<uint8_t> &data){
    for (const uint8_t c : data) {
        cout<<hex<<setw(2)<<setfill('0')<<static_cast<int>(c);
    }
   cout<<dec<<endl;
}


bool ingest::readGH(const string &path ){
     opened=false;
     myFile.open(path, ios::binary);
    if (!myFile) {
        cerr<<"FILE COULDN'T BE OPENED\n";
        return false;
    }
    cout<<"FILE OPENED SUCCESSFULLY\n";

    myFile.read( reinterpret_cast<char*>(&h1),sizeof(globalHeader));
    if (myFile.fail()){cerr<<"FILE COULDN'T BE READ\n";return false;}

    stringstream magicHex;
    magicHex<<hex<<setfill('0')<<setw(8)<<uppercase<<h1.magicNumber;

    cout<<"magic number: "<<magicHex.str()<<endl;
    cout<<"version major: "<<h1.versionMajor<<endl;
    cout<<"version minor: "<<h1.versionMinor<<endl;
    cout<<"snapshot length: "<<h1.snapshotLength<<endl;
    cout<<"link type : "<<h1.linkType<<endl;
     opened=true;
    return true;
}

//this shit ain't easy i'm going crazy , they don't teach this in university , whyyyy??

packetState  ingest::getNextPacket(packet &obj) {
     if (!opened){cerr<<"FILE NOT OPENED\n";return packetState::FAILED;}

     if (!myFile.read(reinterpret_cast<char*>(&pH), sizeof(packetHeader))) {
         if (myFile.eof() && myFile.gcount() == 0 && !myFile.bad()) {
             return packetState::CLEAN_END_0PACKET;
         }
         return packetState::FAILED;
     }
        obj.packetData.resize(pH.file_pLength);

     if (!myFile.read(reinterpret_cast<char*>(obj.packetData.data()), pH.file_pLength)) {
         return packetState::FAILED;
     }

      obj.t = pH.time;
      obj.t_points = pH.timePoints;
      obj.packetLength = pH.pLength;
      obj.linkT  = h1.linkType;
     packetCount++;
     return packetState::COMPLETE_PACKET;
}

bool ingest::readAllPackets() {
     if (!opened) {
         cerr << "FILE NOT OPENED\n";
         return false;
     }
     packet obj;
      packetCount=0;
     packetState x;
     while (true){
       x = getNextPacket(obj);
         if (x == packetState::CLEAN_END_0PACKET) {
             break;
         }
         if (x== packetState::FAILED ){cerr<<"TRUNCATED PACKET DATA AT PACKET "<<packetCount + 1<<endl;return false;}

         cout << "Time : " << obj.t << endl;
         cout << "time in micro/nano s: " << obj.t_points << endl;
         cout << "file's packet length: " << obj.packetData.size() << endl;
         cout << "original packet length : " << obj.packetLength << endl;
         cout << "packet's data :";
         printVector(obj.packetData);

     }
     cout<<"TOTAL PACKETS "<<packetCount<<endl;
     {cout<<"REACHED END OF FILE CLEANLY\n";return true;}

 }

uint64_t  ingest::getPacketCount()const {return packetCount;}