#include <iostream>
#include <fstream>
#include <cstdint>
#include <vector>
#include <cmath>
#include "pe_types.h"
#include "imports.h"

double calculateEntropy(const std::vector<uint8_t>& data) {
    if (data.empty()) return 0.0;

    int counts[256] = {0};
    for (uint8_t b : data) counts[b]++;

    double entropy = 0.0;
    for (int i = 0; i < 256; i++) {
        if (counts[i] == 0) continue;
        double p = static_cast<double>(counts[i]) / data.size();
        entropy -= p * std::log2(p);
    }
    return entropy;
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cerr << "Usage: " << argv[0] << " <path_to_pe_file>\n";
        return 1;
    }

    std::ifstream file(argv[1], std::ios::binary);
    if (!file) {
        std::cerr << "Failed to open file\n";
        return 1;
    }

    // --- DOS Header ---
    char sig[2];
    file.read(sig, 2);
    if (sig[0] != 'M' || sig[1] != 'Z') {
        std::cerr << "Not a valid MZ/PE file\n";
        return 1;
    }
    std::cout << "Valid DOS signature (MZ) found.\n";

    uint32_t e_lfanew = 0;
    file.seekg(0x3C, std::ios::beg);
    file.read(reinterpret_cast<char*>(&e_lfanew), sizeof(e_lfanew));
    std::cout << "e_lfanew (offset to PE header): 0x"
              << std::hex << e_lfanew << std::dec << "\n";

    // --- PE Signature ---
    file.seekg(e_lfanew, std::ios::beg);
    char peSig[4];
    file.read(peSig, 4);
    if (peSig[0] != 'P' || peSig[1] != 'E' || peSig[2] != 0 || peSig[3] != 0) {
        std::cerr << "Invalid PE signature\n";
        return 1;
    }
    std::cout << "Valid PE signature found at offset 0x"
              << std::hex << e_lfanew << std::dec << "\n";

    // --- COFF Header ---
    uint16_t machine = 0;
    uint16_t numberOfSections = 0;
    file.read(reinterpret_cast<char*>(&machine), sizeof(machine));
    file.read(reinterpret_cast<char*>(&numberOfSections), sizeof(numberOfSections));
    std::cout << "Machine type: 0x" << std::hex << machine << std::dec << "\n";
    std::cout << "Number of sections: " << numberOfSections << "\n";

    file.seekg(12, std::ios::cur);

    uint16_t sizeOfOptionalHeader = 0;
    file.read(reinterpret_cast<char*>(&sizeOfOptionalHeader), sizeof(sizeOfOptionalHeader));
    file.seekg(2, std::ios::cur);

    // --- Optional Header ---
    std::streampos optionalHeaderStart = file.tellg();

    uint16_t magic = 0;
    file.read(reinterpret_cast<char*>(&magic), sizeof(magic));
    bool isPE32Plus = (magic == 0x20b);
    std::cout << "Optional header type: " << (isPE32Plus ? "PE32+ (x64)" : "PE32 (x86)") << "\n";

    uint32_t dataDirOffset = isPE32Plus ? 112 : 96;

    file.seekg(optionalHeaderStart + std::streamoff(dataDirOffset + 8 * 1), std::ios::beg);
    uint32_t importRVA = 0, importSize = 0;
    file.read(reinterpret_cast<char*>(&importRVA), sizeof(importRVA));
    file.read(reinterpret_cast<char*>(&importSize), sizeof(importSize));
    std::cout << "Import table RVA: 0x" << std::hex << importRVA
              << ", size: 0x" << importSize << std::dec << "\n";

    file.seekg(optionalHeaderStart + std::streamoff(sizeOfOptionalHeader), std::ios::beg);

    // --- Section Table ---
    std::vector<SectionInfo> sections;
    std::cout << "\n--- Sections ---\n";
    for (uint16_t i = 0; i < numberOfSections; i++) {
        char name[9] = {0};
        file.read(name, 8);

        uint32_t virtualSize = 0;
        file.read(reinterpret_cast<char*>(&virtualSize), sizeof(virtualSize));

        uint32_t virtualAddress = 0;
        file.read(reinterpret_cast<char*>(&virtualAddress), sizeof(virtualAddress));

        uint32_t sizeOfRawData = 0;
        file.read(reinterpret_cast<char*>(&sizeOfRawData), sizeof(sizeOfRawData));

        uint32_t pointerToRawData = 0;
        file.read(reinterpret_cast<char*>(&pointerToRawData), sizeof(pointerToRawData));

        std::streampos tablePos = file.tellg();

        double entropy = 0.0;
        if (sizeOfRawData > 0) {
            std::vector<uint8_t> sectionData(sizeOfRawData);
            file.seekg(pointerToRawData, std::ios::beg);
            file.read(reinterpret_cast<char*>(sectionData.data()), sizeOfRawData);
            entropy = calculateEntropy(sectionData);
        }

        file.seekg(tablePos, std::ios::beg);

        std::cout << name
                  << "\tVirtualSize: 0x" << std::hex << virtualSize
                  << "\tVirtualAddress: 0x" << virtualAddress
                  << "\tRawSize: 0x" << sizeOfRawData << std::dec
                  << "\tEntropy: " << entropy << "\n";

        sections.push_back({std::string(name), virtualAddress, virtualSize, pointerToRawData});

        file.seekg(16, std::ios::cur);
    }

    // --- Imports (вынесено в отдельный модуль imports.cpp) ---
    parseImports(file, importRVA, isPE32Plus, sections);

    return 0;
}
