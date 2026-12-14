#include "packet_ingester.h"
#include <iostream>
#include <fstream>
#include <string>
#include <cstdint>
#include <sstream>
#include <iomanip>
#include <vector>
using namespace std;
int main() {
        ingest x;

        if (!x.readGH("data/test.pcap")) {
            cerr << "TRUNCATED GLOBAL HEADER" << endl ; return 1;
        }
        if (!x.readAllPackets()) {
            return 1;
        }
        return 0;
    }

