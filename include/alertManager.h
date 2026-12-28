/**
#ifndef MINI_IDS_ALERTMANAGER_H
#define MINI_IDS_ALERTMANAGER_H

#endif //MINI_IDS_ALERTMANAGER_H
*/

#pragma once

#include <cstddef>
#include <cstdint>
#include <queue>
#include <string>
#include <vector>

class alertManager {
public:
    enum class Severity {
        LOW = 0,
        MEDIUM = 1,
        HIGH = 2,
        CRITICAL = 3
    };

    enum class AlertType {
        SIG_MATCH,
        PORT_SCAN
    };

    struct Alert {
        std::uint64_t timestamp = 0;
        Severity severity = Severity::MEDIUM;
        AlertType type = AlertType::SIG_MATCH;
        std::uint32_t srcIP = 0;
        std::uint32_t dstIP = 0;
        std::uint16_t srcPort = 0;
        std::uint16_t dstPort = 0;
        std::uint8_t protocol = 0;
        std::string detail;
    };

    // Feeds the Engine Internals panel on the PySide6 SOC dashboard. this is the frontend integration part(nothing technical)
    struct EngineStats {
        std::size_t activeFlows = 0;
        std::size_t expiredFlows = 0;
        std::size_t bucketCount = 0;
        double loadFactor = 0.0;
        std::size_t heapSize = 0;
        std::size_t acStates = 0;
        std::size_t ruleCount = 0;
    };

private:
    struct CompareAlert {
        bool operator()(const Alert& a, const Alert& b) const {
            if (a.severity != b.severity) {
                return static_cast<int>(a.severity) < static_cast<int>(b.severity);
            }
            // Earlier alert comes first when severity ties.
            return a.timestamp > b.timestamp;
        }
    };

    struct IpStat {
        std::uint32_t ip = 0;
        std::size_t count = 0;
    };

    struct TimelineBin {
        std::uint64_t binStart = 0;
        std::size_t packets = 0;
        std::size_t alerts = 0;
    };

    std::priority_queue<Alert, std::vector<Alert>, CompareAlert> alertQueue;
    std::vector<IpStat> ipStats;
    std::vector<TimelineBin> timeline;

    std::uint64_t binSize = 1000000;
    std::uint64_t maxBinStart = 0;
    bool guiMode = false;

    std::size_t totalPackets = 0;
    std::size_t totalAlerts = 0;
    std::size_t sigMatchCount = 0;
    std::size_t portScanCount = 0;

    std::size_t criticalCount = 0;
    std::size_t highCount = 0;
    std::size_t mediumCount = 0;
    std::size_t lowCount = 0;

    void recordIp(std::uint32_t srcIP);
    TimelineBin& getOrCreateBin(std::uint64_t timestamp);
    void printAlertLine(const Alert& alert) const;
    std::vector<IpStat> getSortedTopIps(std::size_t limit) const;

    static std::string sanitizeField(const std::string& text);

public:
    //rubbish gui , not my area of interest
    // timelineBinSize must match Module 2's timestamp unit (e.g. 1000000 for us, 1 for sec).
    // Set guiMode = true when launched by the PySide6 dashboard.
    explicit alertManager(std::uint64_t timelineBinSize = 1000000, bool guiMode = false);

    void recordPacket(std::uint64_t timestamp);
    void addAlert(const Alert& alert);

    void printRankedAlerts() const;
    void printSummary() const;
    void printSummary(const EngineStats& stats) const;

    std::size_t getTotalAlerts() const { return totalAlerts; }
    std::size_t getTotalPackets() const { return totalPackets; }

    static std::string ipToString(std::uint32_t ip);
    static std::string severityToString(Severity sev);
    static std::string typeToString(AlertType type);
};


