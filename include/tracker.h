//
// Created by Ibraheem on 12/27/2026.
//
/**
#ifndef MINI_IDS_TRACKER_H
#define MINI_IDS_TRACKER_H

#endif //MINI_IDS_TRACKER_H
*/
#pragma once
#include <cstddef>
#include <cstdint>
#include <vector>
#include <queue>

//writing your own map is no joke


 class tracker {
 public:
     struct key {
         std::uint32_t sIP;
         std::uint32_t dIP;
         std::uint16_t sPort;
         std::uint16_t dPort;
         std::uint8_t protocoll;
         bool isEqual(const key& a, const key& b) {
             return a.sIP == b.sIP && a.protocoll == b.protocoll && a.sPort == b.sPort && a.dIP == b.dIP && a.dPort == b.dPort;

         }
     };
     //packet data goes in here
     struct value {
         std::uint64_t packetCount;
        std:: uint64_t byteCount;
         std::uint64_t firstSeen;
         std::uint64_t lastSeen;

     };
 private:
     //one node
     struct Node {
         key k;
         value v;
         Node* next=nullptr;
     };
// heap

     struct ExpiryEntry {
         std::uint64_t lastSeen;
         key k;
     };

     struct CompareExpiry {
         bool operator()(const ExpiryEntry& a, const ExpiryEntry& b) const {
             return a.lastSeen > b.lastSeen;
         }
     };

     std::priority_queue<ExpiryEntry, std::vector<ExpiryEntry>, CompareExpiry> expiryQueue;



     std::vector<Node*> buckets;
     std::size_t count=0;
     const double maxSize = 0.75;

     //private methods :
     std::size_t  hash(const key& k)const;

     void rehash(std::vector<Node*> &buckets) ;

 public:
     //methods public are:
     explicit tracker(std::uint64_t bSize) {
         if (bSize==0){bSize = 16 ;}
         buckets.resize(bSize,nullptr);
     }
     //destructor
     ~tracker() {
         for (Node* n : buckets) {
             while (n!=nullptr) {
                 Node *temp = n->next;
                 delete n;
                 n=temp;
             }
         }
     }

     void insertOrUpdate(const key& k, std::uint64_t byteCount, std::uint64_t timestamp);


     value* find(const key& k);
     bool remove(const key& k);

     //heap method
     std::size_t expireIdle(std::uint64_t now, std::uint64_t idleTimeout);

     std::size_t getCount() const { return count; }
     std::size_t getBucketCount() const { return buckets.size(); }
     std::size_t getHeapSize() const { return expiryQueue.size(); }

     //AVOIDS ACCIDENTAL COPYING
     tracker(const tracker&) = delete;
     tracker& operator=(const tracker&) = delete;

 };