//
// Created by Ibraheem on 12/27/2026.
//

#include "detector.h"

PortScanDetector::ScanState::~ScanState() {
    for (PortNode* head : portBuckets) {
        PortNode* current = head;
        while (current != nullptr) {
            PortNode* nextNode = current->next;
            delete current;
            current = nextNode;
        }
    }
}

PortScanDetector::PortScanDetector(std::uint64_t windowSize,
                                   std::size_t threshold,
                                   std::size_t initialBuckets)
    : windowSize(windowSize), threshold(threshold == 0 ? 1 : threshold) {
    if (initialBuckets == 0) {
        initialBuckets = 16;
    }
    ipBuckets.resize(initialBuckets, nullptr);
}

PortScanDetector::~PortScanDetector() {
    for (IPNode* head : ipBuckets) {
        IPNode* current = head;
        while (current != nullptr) {
            IPNode* nextNode = current->next;
            delete current;  //free the memory
            current = nextNode;
        }
    }
}

std::size_t PortScanDetector::hashIP(std::uint32_t ip) const {
    std::size_t h = static_cast<std::size_t>(ip);
    h = (h ^ (h >> 16)) * 131;
    return h % ipBuckets.size();
}

std::size_t PortScanDetector::hashPort(std::uint16_t port) {
    return static_cast<std::size_t>(port) % ScanState::PORT_BUCKET_COUNT;
}

void PortScanDetector::rehashIPs() {
    std::vector<IPNode*> oldBuckets;
    oldBuckets.swap(ipBuckets);
    ipBuckets.resize(oldBuckets.size() * 2, nullptr);

    for (IPNode* head : oldBuckets) {
        IPNode* current = head;
        while (current != nullptr) {
            IPNode* nextNode = current->next;
            std::size_t newIndex = hashIP(current->srcIP);
            current->next = ipBuckets[newIndex];
            ipBuckets[newIndex] = current;
            current = nextNode;
        }
    }
}

PortScanDetector::ScanState& PortScanDetector::getOrCreateState(std::uint32_t srcIP) {
    std::size_t index = hashIP(srcIP);
    IPNode* current = ipBuckets[index];
    while (current != nullptr) {
        if (current->srcIP == srcIP) {
            return current->state;
        }
        current = current->next;
    }

    if (static_cast<double>(ipCount + 1) >
        static_cast<double>(ipBuckets.size()) * MAX_LOAD_FACTOR) {
        rehashIPs();
        index = hashIP(srcIP);
    }

    IPNode* node = new IPNode();
    node->srcIP = srcIP;
    node->next = ipBuckets[index];
    ipBuckets[index] = node;
    ++ipCount;
    return node->state;
}

void PortScanDetector::incrementPort(ScanState& state, std::uint16_t dstPort) {
    std::size_t index = hashPort(dstPort);
    PortNode* current = state.portBuckets[index];
    while (current != nullptr) {
        if (current->port == dstPort) {
            ++current->count;
            return;
        }
        current = current->next;
    }

    PortNode* node = new PortNode{dstPort, 1, state.portBuckets[index]};
    state.portBuckets[index] = node;
    ++state.distinctPorts;
}

void PortScanDetector::decrementPort(ScanState& state, std::uint16_t dstPort) {
    std::size_t index = hashPort(dstPort);
    PortNode* current = state.portBuckets[index];
    PortNode* previous = nullptr;

    while (current != nullptr) {
        if (current->port == dstPort) {
            if (current->count > 1) {
                --current->count;
            } else {
                if (previous == nullptr) {
                    state.portBuckets[index] = current->next;
                } else {
                    previous->next = current->next;
                }
                delete current;
                if (state.distinctPorts > 0) {
                    --state.distinctPorts;
                }
            }
            return;
        }
        previous = current;
        current = current->next;
    }
}

bool PortScanDetector::recordPacket(std::uint32_t srcIP,
                                    std::uint16_t dstPort,
                                    std::uint64_t timestamp) {
    ScanState& state = getOrCreateState(srcIP);
    while (!state.q.empty() &&
           timestamp >= state.q.front().timestamp &&
           (timestamp - state.q.front().timestamp) > windowSize) {
        decrementPort(state, state.q.front().dstPort);
        state.q.pop();
    }

    state.q.push(ScanEvent{timestamp, dstPort});
    incrementPort(state, dstPort);

    if (state.distinctPorts >= threshold) {
        if (!state.alerted) {
            state.alerted = true;
            return true;
        }
        return false;
    }

    state.alerted = false;
    return false;
}

std::size_t PortScanDetector::getDistinctPortCount(std::uint32_t srcIP) const {
    std::size_t index = hashIP(srcIP);
    const IPNode* current = ipBuckets[index];
    while (current != nullptr) {
        if (current->srcIP == srcIP) {
            return current->state.distinctPorts;
        }
        current = current->next;
    }
    return 0;
}
