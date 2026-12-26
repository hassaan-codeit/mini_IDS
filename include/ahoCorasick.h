//
// Created by Ibraheem on 12/23/2026.
//
/**
#ifndef MINI_IDS_AHOCORASICK_H
#define MINI_IDS_AHOCORASICK_H

#endif //MINI_IDS_AHOCORASICK_H */
#pragma once
#include <array>
#include <cstddef>
#include <string>
#include <vector>
#include <cstdint>

struct Matched {
    int matchedID;
    std::size_t startingPoint;
};

class ahoCorasick {
    public:
    ahoCorasick();
    int addString(const std::string& word);
    void addFLinks();
  std::  vector<Matched> search( const std:: uint8_t* data, std::size_t length)const;


    private:
    struct Node {
       std:: array<int,256> successor;
        int fail=0;
        std::vector<int> output;
        Node(){successor.fill(-1);}
    };

    //attributes are:
  std::  vector<Node> allNodes;
   std:: vector< std::size_t> lengths;
    bool isBuilt=false;

};
