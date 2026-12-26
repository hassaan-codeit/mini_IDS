//
// Created by Ibraheem on 12/23/2026.
//
#include "ahoCorasick.h"
#include <queue>
#include <cstdint>
using namespace std;

ahoCorasick::ahoCorasick() {
    Node root;
    allNodes.push_back(root);

}

int ahoCorasick::addString(const std::string& word) {
    if (word.empty() || isBuilt){return -1;}

    int currentNode=0;
    for (char c : word) {
        uint8_t cc = static_cast<uint8_t>(c);
        if (allNodes[currentNode].successor[cc]==-1) {
            int newNode = static_cast<int>(allNodes.size());
            allNodes.emplace_back();
            allNodes[currentNode].successor[cc] = newNode;
        }
        currentNode = allNodes[currentNode].successor[cc];
    }

    int id = lengths.size();
    lengths.push_back(word.size());
    allNodes[currentNode].output.push_back(id);

    return id;
}
//annoying shit
void ahoCorasick:: addFLinks() {

    if (isBuilt){return;}
    queue<int> flessNodes;

    //first add suceesors of roots (they fail to root ,so annoying)
   for (int s : allNodes[0].successor) {
       if (s !=-1) {
           allNodes[s].fail=0;
           flessNodes.push(s);
       }
   }
    while (!flessNodes.empty()) {
        int currentParent = flessNodes.front();
        flessNodes.pop();

        for (int i=0;i<256;i++) {
            if (allNodes[currentParent].successor[i]==-1){continue;}
            int child = allNodes[currentParent].successor[i];

            int failureLink = allNodes[currentParent].fail;
            //wait wth am i even doing?
            while (failureLink!=0 && allNodes[failureLink].successor[i]==-1) {
                failureLink = allNodes[failureLink].fail;

            }
            if (allNodes[failureLink].successor[i]!=-1) {
                allNodes[child].fail =  allNodes[failureLink].successor[i];
            }
            else {
                allNodes[child].fail = 0;
            }
            //needs output copying , idk how that shit works (laterr!!);
            for (int id : allNodes[allNodes[child].fail].output) {
                allNodes[child].output.push_back(id);
            }  //yeah i can cook !

            flessNodes.push(child);
        }
    }

    isBuilt = true;

}
//searching words from trie
//almost vibe coded :(
std::vector<Matched> ahoCorasick::search(const std::uint8_t* data, std::size_t length) const {
    std::vector<Matched> matches;
    if (!isBuilt || data == nullptr || length == 0) {
        return matches;
    }
    int currentNode = 0;
    for (std::size_t i = 0; i < length; ++i) {
        std::uint8_t byte = data[i];
        while (currentNode != 0 && allNodes[currentNode].successor[byte] == -1) {
            currentNode = allNodes[currentNode].fail;
        }

        if (allNodes[currentNode].successor[byte] != -1) {
            currentNode = allNodes[currentNode].successor[byte];
        }

        for (int id : allNodes[currentNode].output) {
            matches.push_back({id, i + 1 - lengths[id]});
        }
    }

    return matches;
}
