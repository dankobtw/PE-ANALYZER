#ifndef PE_TYPES_H
#define PE_TYPES_H

#include <cstdint>
#include <string>

// Информация об одной секции PE-файла, нужна и для чтения секций,
// и для модуля импортов (для конвертации RVA -> файловое смещение)
struct SectionInfo {
    std::string name;
    uint32_t virtualAddress;
    uint32_t virtualSize;
    uint32_t pointerToRawData;
};

#endif
