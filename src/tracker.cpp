//
// Created by Ibraheem on 12/27/2026.
//
#include "tracker.h"
#include <iostream>
#include <cstdint>
#include <cstddef>
#include <vector>
using namespace std;

std::size_t tracker:: hash(const key& k)const{
   std ::size_t decider = 0;
   decider = decider*131 + k.sIP;
   decider= decider*131 + k.dIP;
   decider= decider*131 + k.sPort;
   decider= decider*131 + k.dPort;
   decider= decider*131 + k.protocoll;
   return decider%buckets.size();
}

tracker::value* tracker::find(const key& k) {
   std::size_t index = hash(k);
   Node *current = buckets[index];
   while (current!=nullptr) {
      if (current->k.isEqual(current->k,k)) {
         return &current->v;
      }
      current=current->next;
   }
   return nullptr;
}

//resize it

void tracker:: rehash(std::vector<Node*> &buckets) {
   std::vector<Node*> oldBucket;
   oldBucket.swap(buckets);
   buckets.resize(oldBucket.size()*2,nullptr);

    for (Node* bucket : oldBucket) {

       while (bucket!=nullptr) {
          Node *nextt = bucket->next;
          std::size_t newIndex = hash(bucket->k);
          bucket->next = buckets[newIndex];
          buckets[newIndex] = bucket;
          bucket=nextt;
       }
    }
}

 void tracker::insertOrUpdate(const key& k, std::uint64_t byteCount, std::uint64_t timestamp) {
    size_t index = hash(k);
   Node *current = buckets[index];
   while (current!=nullptr) {
      if (current->k.isEqual(current->k,k)) {
         current->v.packetCount++;
         current->v.byteCount += byteCount;
         current->v.lastSeen = timestamp;
         expiryQueue.push({timestamp, k});

         return ;
      }
      current = current->next;

   }

   if (double(count+1)>double(buckets.size()*maxSize)) {
      rehash(buckets);
       index = hash(k);
   }

      Node *neww = new Node  {k,{1,byteCount,timestamp,timestamp},buckets[index]};
      buckets[index] = neww;
      count++; expiryQueue.push({timestamp, k});


   }

 //remove from table :

bool tracker:: remove(const key& k) {
   std::size_t index = hash(k);
   Node *current = buckets[index];
   Node* previous = nullptr;
   while (current!=nullptr) {
      if (current->k.isEqual(current->k,k)) {
         if (previous==nullptr) {
            buckets[index] = current->next;
         }
         else {
            previous->next = current->next;
         }
            delete current;
            --count;
            return true;
         }

      previous=current;current=current->next;
   }
   return false;
}

//cookeddddd
std::size_t tracker::expireIdle(std::uint64_t now, std::uint64_t idleTimeout) {
   std::size_t removed = 0;

   while (!expiryQueue.empty()) {
      const ExpiryEntry& oldest = expiryQueue.top();
      if (now < oldest.lastSeen || (now - oldest.lastSeen) <= idleTimeout) {
         break;
      }
      ExpiryEntry entry = oldest;
      expiryQueue.pop();

      value* v = find(entry.k);
      if (v != nullptr && v->lastSeen == entry.lastSeen) {
         if (remove(entry.k)) {
            ++removed;
         }
      }
   }

   return removed;
}

