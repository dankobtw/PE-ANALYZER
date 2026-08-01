#ifndef PE_TYPES_H
#define PE_TYPES_H

#include <cstdint>
#include <string>

struct SectionInfo {
    std::string name;
    uint32_t virtualAddress;
    uint32_t virtualSize;
    uint32_t pointerToRawData;
};

#endif
