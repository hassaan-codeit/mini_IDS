#include <cstddef>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "ahoCorasick.h"
#include "alertManager.h"
#include "detector.h"
#include "packet_ingester.h"
#include "protocolParser.h"
#include "tracker.h"

namespace {

bool loadRules(const std::string& path, std::vector<std::string>& rules) {
    std::ifstream file(path);
    if (!file.is_open()) {
        std::cerr << "Error: could not open rules file: " << path << '\n';
        return false;
    }

    std::string line;
    while (std::getline(file, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (!line.empty() && line.front() != '#') {
            rules.push_back(line);
        }
    }

    if (file.bad()) {
        std::cerr << "Error: could not read rules file: " << path << '\n';
        return false;
    }
    return true;
}

}  // namespace

int main(int argc, char* argv[]) {
    std::string pcapPath;
    std::string rulesPath;
    bool guiMode = false;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--gui") {
            guiMode = true;
        } else if (pcapPath.empty()) {
            pcapPath = arg;
        } else if (rulesPath.empty()) {
            rulesPath = arg;
        } else {
            std::cerr << "Usage: mini_ids <pcap_file> <rules_file> [--gui]\n";
            return 1;
        }
    }

    if (pcapPath.empty() || rulesPath.empty()) {
        std::cerr << "Usage: mini_ids <pcap_file> <rules_file> [--gui]\n";
        return 1;
    }

    constexpr std::uint64_t unitsPerSecond = 1000000;
    constexpr std::uint64_t timelineBinSize = unitsPerSecond;
    constexpr std::uint64_t scanWindow = 5 * unitsPerSecond;
    constexpr std::size_t scanThreshold = 20;
    constexpr std::uint64_t flowIdleTimeout = 30 * unitsPerSecond;
    constexpr std::size_t initialBuckets = 1024;

    std::vector<std::string> rules;
    if (!loadRules(rulesPath, rules)) {
        return 1;
    }

    ahoCorasick signatureMatcher;
    for (const std::string& rule : rules) {
        if (signatureMatcher.addString(rule) < 0) {
            std::cerr << "Error: could not add signature rule\n";
            return 1;
        }
    }
    signatureMatcher.addFLinks();

    ingest packetIngester;
    if (!packetIngester.readGH(pcapPath)) {
        std::cerr << "Error: could not read capture file: " << pcapPath << '\n';
        return 1;
    }

    protocolParser parser;
    tracker flowTracker(initialBuckets);
    PortScanDetector scanDetector(scanWindow, scanThreshold, initialBuckets);
    alertManager manager(timelineBinSize, guiMode);

    std::size_t expiredFlows = 0;
    for (;;) {
        packet rawPacket;
        const packetState readState = packetIngester.getNextPacket(rawPacket);
        if (readState == packetState::CLEAN_END_0PACKET) {
            break;
        }
        if (readState == packetState::FAILED) {
            std::cerr << "Error: failed while reading capture file: " << pcapPath << '\n';
            return 1;
        }
        if (readState != packetState::COMPLETE_PACKET) {
            std::cerr << "Error: packet ingester returned an unsupported status\n";
            return 1;
        }

        parsedPacket parsed;
        const status parseStatus = parser.parsePacket(rawPacket, parsed);
        if (parseStatus != status::FINE) {
            continue;
        }

        const std::uint64_t timestamp =
            static_cast<std::uint64_t>(parsed.timestamp) * unitsPerSecond +
            parsed.timestamp_points;
        manager.recordPacket(timestamp);
        expiredFlows += flowTracker.expireIdle(timestamp, flowIdleTimeout);

        const tracker::key flowKey{
            parsed.sourceIP,
            parsed.destinationIP,
            parsed.sourcePort,
            parsed.destinationPort,
            parsed.protocolNumber
        };
        flowTracker.insertOrUpdate(flowKey, rawPacket.packetLength, timestamp);

        if (scanDetector.recordPacket(parsed.sourceIP, parsed.destinationPort, timestamp)) {
            alertManager::Alert alert;
            alert.timestamp = timestamp;
            alert.severity = alertManager::Severity::HIGH;
            alert.type = alertManager::AlertType::PORT_SCAN;
            alert.srcIP = parsed.sourceIP;
            alert.dstPort = parsed.destinationPort;
            alert.protocol = parsed.protocolNumber;
            alert.detail = "Scanned " +
                           std::to_string(scanDetector.getDistinctPortCount(parsed.sourceIP)) +
                           " distinct ports in window";
            manager.addAlert(alert);
        }

        if (parsed.payloadSize == 0 ||
            parsed.payloadStart > rawPacket.packetData.size() ||
            parsed.payloadSize > rawPacket.packetData.size() - parsed.payloadStart) {
            continue;
        }

        const std::uint8_t* payload = rawPacket.packetData.data() + parsed.payloadStart;
        const std::vector<Matched> matches = signatureMatcher.search(payload, parsed.payloadSize);
        for (const Matched& match : matches) {
            if (match.matchedID < 0 ||
                static_cast<std::size_t>(match.matchedID) >= rules.size()) {
                std::cerr << "Error: signature matcher returned an invalid rule ID\n";
                return 1;
            }

            alertManager::Alert alert;
            alert.timestamp = timestamp;
            alert.severity = alertManager::Severity::CRITICAL;
            alert.type = alertManager::AlertType::SIG_MATCH;
            alert.srcIP = parsed.sourceIP;
            alert.dstIP = parsed.destinationIP;
            alert.srcPort = parsed.sourcePort;
            alert.dstPort = parsed.destinationPort;
            alert.protocol = parsed.protocolNumber;
            alert.detail = "Rule \"" + rules[static_cast<std::size_t>(match.matchedID)] +
                           "\" matched at payload offset " + std::to_string(match.startingPoint);
            manager.addAlert(alert);
        }
    }

    alertManager::EngineStats stats;
    stats.activeFlows = flowTracker.getCount();
    stats.expiredFlows = expiredFlows;
    stats.bucketCount = flowTracker.getBucketCount();
    stats.loadFactor = static_cast<double>(stats.activeFlows) /
                       static_cast<double>(stats.bucketCount);
    stats.heapSize = flowTracker.getHeapSize();
    stats.ruleCount = rules.size();

    manager.printRankedAlerts();
    manager.printSummary(stats);
    return 0;
}
