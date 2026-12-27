
// Created by Ibraheem on 12/27/2026.
//
/**
#ifndef MINI_IDS_DETECTOR_H
#define MINI_IDS_DETECTOR_H

#endif //MINI_IDS_DETECTOR_H
*/

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <queue>
#include <vector>

class PortScanDetector {
private:
    struct ScanEvent {
        std::uint64_t timestamp = 0;
        std::uint16_t dstPort = 0;
    };

    struct PortNode {
        std::uint16_t port = 0;
        std::size_t count = 0;
        PortNode* next = nullptr;
    };

    struct ScanState {
        static constexpr std::size_t PORT_BUCKET_COUNT = 64;

        std::queue<ScanEvent> q;
        std::array<PortNode*, PORT_BUCKET_COUNT> portBuckets{};
        std::size_t distinctPorts = 0;
        bool alerted = false;

        ScanState() = default;
        ~ScanState();

        ScanState(const ScanState&) = delete;
        ScanState& operator=(const ScanState&) = delete;
    };

    struct IPNode {
        std::uint32_t srcIP = 0;
        ScanState state;
        IPNode* next = nullptr;
    };

    std::vector<IPNode*> ipBuckets;
    std::size_t ipCount = 0;
    static constexpr double MAX_LOAD_FACTOR = 0.75;

    std::uint64_t windowSize;
    std::size_t threshold;

    std::size_t hashIP(std::uint32_t ip) const;
    static std::size_t hashPort(std::uint16_t port);

    void rehashIPs();
    ScanState& getOrCreateState(std::uint32_t srcIP);
    void incrementPort(ScanState& state, std::uint16_t dstPort);
    void decrementPort(ScanState& state, std::uint16_t dstPort);

public:
    PortScanDetector(std::uint64_t windowSize,
                     std::size_t threshold,
                     std::size_t initialBuckets = 1024);
    ~PortScanDetector();

    PortScanDetector(const PortScanDetector&) = delete;
    PortScanDetector& operator=(const PortScanDetector&) = delete;
    bool recordPacket(std::uint32_t srcIP,
                      std::uint16_t dstPort,
                      std::uint64_t timestamp);

    std::size_t getDistinctPortCount(std::uint32_t srcIP) const;
    std::uint64_t getWindowSize() const { return windowSize; }
    std::size_t getThreshold() const { return threshold; }
};

