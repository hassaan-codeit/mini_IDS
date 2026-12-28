
//for the beautiful dashboard
#include "alertManager.h"

#include <algorithm>
#include <iomanip>
#include <iostream>
#include <sstream>

alertManager::alertManager(std::uint64_t timelineBinSize, bool guiMode)
    : binSize(timelineBinSize == 0 ? 1 : timelineBinSize), guiMode(guiMode) {}

void alertManager::recordPacket(std::uint64_t timestamp) {
    ++totalPackets;
    ++getOrCreateBin(timestamp).packets;
}

void alertManager::addAlert(const Alert& alert) {
    ++totalAlerts;

    if (alert.type == AlertType::SIG_MATCH) {
        ++sigMatchCount;
    } else {
        ++portScanCount;
    }

    switch (alert.severity) {
        case Severity::CRITICAL: ++criticalCount; break;
        case Severity::HIGH:     ++highCount;     break;
        case Severity::MEDIUM:   ++mediumCount;   break;
        case Severity::LOW:      ++lowCount;      break;
    }

    recordIp(alert.srcIP);
    ++getOrCreateBin(alert.timestamp).alerts;
    alertQueue.push(alert);

    printAlertLine(alert);
}

void alertManager::recordIp(std::uint32_t srcIP) {
    for (IpStat& entry : ipStats) {
        if (entry.ip == srcIP) {
            ++entry.count;
            return;
        }
    }
    ipStats.push_back(IpStat{srcIP, 1});
}

alertManager::TimelineBin& alertManager::getOrCreateBin(std::uint64_t timestamp) {
    std::uint64_t binStart = (timestamp / binSize) * binSize;

    if (timeline.empty()) {
        timeline.push_back(TimelineBin{binStart, 0, 0});
        maxBinStart = binStart;
        return timeline.back();
    }

    if (binStart == timeline.back().binStart) {
        return timeline.back();
    }

    if (binStart > maxBinStart) {
        timeline.push_back(TimelineBin{binStart, 0, 0});
        maxBinStart = binStart;
        return timeline.back();
    }

    // Fallback for out-of-order packets.
    for (std::size_t i = timeline.size(); i > 0; --i) {
        if (timeline[i - 1].binStart == binStart) {
            return timeline[i - 1];
        }
    }

    timeline.push_back(TimelineBin{binStart, 0, 0});
    return timeline.back();
}

std::string alertManager::sanitizeField(const std::string& text) {
    std::string clean = text;
    for (char& ch : clean) {
        if (ch == '|' || ch == '\n' || ch == '\r') {
            ch = ' ';
        }
    }
    return clean;
}

std::string alertManager::ipToString(std::uint32_t ip) {
    std::ostringstream oss;
    oss << ((ip >> 24) & 0xFF) << '.'
        << ((ip >> 16) & 0xFF) << '.'
        << ((ip >> 8) & 0xFF) << '.'
        << (ip & 0xFF);
    return oss.str();
}

std::string alertManager::severityToString(Severity sev) {
    switch (sev) {
        case Severity::CRITICAL: return "CRITICAL";
        case Severity::HIGH:     return "HIGH";
        case Severity::MEDIUM:   return "MEDIUM";
        case Severity::LOW:      return "LOW";
        default:                 return "UNKNOWN";
    }
}

std::string alertManager::typeToString(AlertType type) {
    return (type == AlertType::SIG_MATCH) ? "SIG_MATCH" : "PORT_SCAN";
}

std::vector<alertManager::IpStat> alertManager::getSortedTopIps(std::size_t limit) const {
    std::vector<IpStat> sorted = ipStats;
    std::sort(sorted.begin(), sorted.end(), [](const IpStat& a, const IpStat& b) {
        if (a.count != b.count) {
            return a.count > b.count;
        }
        return a.ip < b.ip;
    });
    if (sorted.size() > limit) {
        sorted.resize(limit);
    }
    return sorted;
}

void alertManager::printAlertLine(const Alert& alert) const {
    std::string srcStr = ipToString(alert.srcIP);
    std::string dstStr = (alert.type == AlertType::PORT_SCAN && alert.dstIP == 0)
                             ? "Multiple"
                             : ipToString(alert.dstIP);
    std::string detailStr = sanitizeField(alert.detail);

    if (guiMode) {
        std::cout << "ALERT"
                  << "|ts=" << alert.timestamp
                  << "|sev=" << severityToString(alert.severity)
                  << "|type=" << typeToString(alert.type)
                  << "|src=" << srcStr
                  << "|dst=" << dstStr
                  << "|sport=" << alert.srcPort
                  << "|dport=" << alert.dstPort
                  << "|proto=" << static_cast<unsigned int>(alert.protocol)
                  << "|detail=" << detailStr
                  << '\n';
        return;
    }

    std::cout << '[' << alert.timestamp << "] "
              << '[' << severityToString(alert.severity) << "] "
              << typeToString(alert.type) << ' '
              << srcStr << " -> " << dstStr
              << " | " << detailStr
              << '\n';
}

void alertManager::printRankedAlerts() const {
    // GUI already receives every ALERT| line live and sorts in the table.
    if (guiMode) {
        return;
    }

    std::cout << "\n=== Alerts Ranked by Severity (" << totalAlerts << ") ===\n";
    if (alertQueue.empty()) {
        std::cout << "No alerts detected.\n";
        return;
    }

    auto copy = alertQueue;
    while (!copy.empty()) {
        printAlertLine(copy.top());
        copy.pop();
    }
}

void alertManager::printSummary() const {
    EngineStats empty;
    printSummary(empty);
}

void alertManager::printSummary(const EngineStats& stats) const {
    std::vector<IpStat> topIps = getSortedTopIps(5);
    std::string topIpStr = topIps.empty() ? "none" : ipToString(topIps[0].ip);
    std::size_t topIpCount = topIps.empty() ? 0 : topIps[0].count;

    if (guiMode) {
        std::vector<TimelineBin> sortedBins = timeline;
        std::sort(sortedBins.begin(), sortedBins.end(),
                  [](const TimelineBin& a, const TimelineBin& b) {
                      return a.binStart < b.binStart;
                  });

        for (const TimelineBin& bin : sortedBins) {
            std::cout << "TIMELINE"
                      << "|bin=" << bin.binStart
                      << "|packets=" << bin.packets
                      << "|alerts=" << bin.alerts
                      << '\n';
        }

        for (const IpStat& entry : topIps) {
            std::cout << "TOP_IP"
                      << "|ip=" << ipToString(entry.ip)
                      << "|count=" << entry.count
                      << '\n';
        }

        std::ostringstream loadOss;
        loadOss << std::fixed << std::setprecision(2) << stats.loadFactor;

        std::cout << "ENGINE"
                  << "|active_flows=" << stats.activeFlows
                  << "|expired_flows=" << stats.expiredFlows
                  << "|buckets=" << stats.bucketCount
                  << "|load=" << loadOss.str()
                  << "|heap=" << stats.heapSize
                  << "|ac_states=" << stats.acStates
                  << "|rules=" << stats.ruleCount
                  << '\n';

        std::cout << "SUMMARY"
                  << "|packets=" << totalPackets
                  << "|total=" << totalAlerts
                  << "|sig=" << sigMatchCount
                  << "|scan=" << portScanCount
                  << "|crit=" << criticalCount
                  << "|high=" << highCount
                  << "|med=" << mediumCount
                  << "|low=" << lowCount
                  << "|top_ip=" << topIpStr
                  << "|top_ip_count=" << topIpCount
                  << '\n';
        return;
    }

    std::ostringstream loadOss;
    loadOss << std::fixed << std::setprecision(2) << stats.loadFactor;

    std::cout << "\n=== Scan Summary ===\n"
              << "Packets Processed : " << totalPackets << '\n'
              << "Total Alerts      : " << totalAlerts
              << " (Signatures: " << sigMatchCount
              << ", Port Scans: " << portScanCount << ")\n"
              << "By Severity       : CRITICAL=" << criticalCount
              << ", HIGH=" << highCount
              << ", MEDIUM=" << mediumCount
              << ", LOW=" << lowCount << '\n'
              << "Top Source IP     : " << topIpStr << " (" << topIpCount << " alerts)\n"
              << "Engine Internals  : active_flows=" << stats.activeFlows
              << ", expired_flows=" << stats.expiredFlows
              << ", buckets=" << stats.bucketCount
              << ", load=" << loadOss.str()
              << ", heap=" << stats.heapSize
              << ", ac_states=" << stats.acStates
              << ", rules=" << stats.ruleCount << '\n';
}
