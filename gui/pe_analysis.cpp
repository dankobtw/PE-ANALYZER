#include "pe_analysis.h"
#include "pe_types.h"
#include <fstream>
#include <sstream>
#include <vector>
#include <cstdint>
#include <cmath>

static const std::vector<std::string> suspiciousApis = {
    "VirtualAlloc", "VirtualAllocEx", "VirtualProtect",
    "CreateRemoteThread", "WriteProcessMemory", "ReadProcessMemory",
    "WinExec", "ShellExecuteA", "ShellExecuteW",
    "URLDownloadToFileA", "URLDownloadToFileW", "InternetOpenUrlA",
    "CryptGenRandom", "CryptEncrypt", "CryptDecrypt",
    "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
    "GetProcAddress", "LoadLibraryA", "LoadLibraryW",
    "SetWindowsHookExA", "SetWindowsHookExW",
    "RegSetValueExA", "RegSetValueExW",
    "NtQuerySystemInformation", "AdjustTokenPrivileges"
};

static bool isSuspicious(const std::string& funcName) {
    for (const auto& api : suspiciousApis) {
        if (funcName == api) return true;
    }
    return false;
}

static double calculateEntropy(const std::vector<uint8_t>& data) {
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

static uint32_t rvaToOffset(uint32_t rva, const std::vector<SectionInfo>& sections) {
    for (const auto& sec : sections) {
        if (rva >= sec.virtualAddress && rva < sec.virtualAddress + sec.virtualSize) {
            return sec.pointerToRawData + (rva - sec.virtualAddress);
        }
    }
    return 0;
}

static std::string readCString(std::ifstream& file) {
    std::string result;
    char c;
    while (file.get(c) && c != '\0') result += c;
    return result;
}

std::string fixLineEndings(const std::string& text) {
    std::string result;
    result.reserve(text.size());
    for (char c : text) {
        if (c == '\n') result += "\r\n";
        else result += c;
    }
    return result;
}

AnalysisResult analyzePE(const std::string& path, ProgressCallback progressCallback) {
    AnalysisResult result;
    std::ostringstream sectionsOut;
    std::ostringstream importsOut;
    progressCallback(0);

    std::ifstream file(path, std::ios::binary);
    if (!file) {
        sectionsOut << "Failed to open file.\n";
        result.sectionsReport = sectionsOut.str();
        progressCallback(100);
        return result;
    }

    // Размер файла - нужен для статус-бара
    file.seekg(0, std::ios::end);
    result.fileSizeBytes = static_cast<uint64_t>(file.tellg());
    file.seekg(0, std::ios::beg);

    char sig[2];
    file.read(sig, 2);
    if (sig[0] != 'M' || sig[1] != 'Z') {
        sectionsOut << "Not a valid MZ/PE file.\n";
        result.sectionsReport = sectionsOut.str();
        progressCallback(100);
        return result;
    }
    sectionsOut << "Valid DOS signature (MZ) found.\n";
    progressCallback(10);

    uint32_t e_lfanew = 0;
    file.seekg(0x3C, std::ios::beg);
    file.read(reinterpret_cast<char*>(&e_lfanew), sizeof(e_lfanew));

    file.seekg(e_lfanew, std::ios::beg);
    char peSig[4];
    file.read(peSig, 4);
    if (peSig[0] != 'P' || peSig[1] != 'E' || peSig[2] != 0 || peSig[3] != 0) {
        sectionsOut << "Invalid PE signature.\n";
        result.sectionsReport = sectionsOut.str();
        progressCallback(100);
        return result;
    }
    sectionsOut << "Valid PE signature found.\n";
    progressCallback(20);

    uint16_t machine = 0, numberOfSections = 0;
    file.read(reinterpret_cast<char*>(&machine), sizeof(machine));
    file.read(reinterpret_cast<char*>(&numberOfSections), sizeof(numberOfSections));
    sectionsOut << "Machine type: 0x" << std::hex << machine << std::dec << "\n";
    sectionsOut << "Number of sections: " << numberOfSections << "\n";

    file.seekg(12, std::ios::cur);

    uint16_t sizeOfOptionalHeader = 0;
    file.read(reinterpret_cast<char*>(&sizeOfOptionalHeader), sizeof(sizeOfOptionalHeader));
    file.seekg(2, std::ios::cur);

    std::streampos optionalHeaderStart = file.tellg();
    uint16_t magic = 0;
    file.read(reinterpret_cast<char*>(&magic), sizeof(magic));
    bool isPE32Plus = (magic == 0x20b);
    sectionsOut << "Optional header type: " << (isPE32Plus ? "PE32+ (x64)" : "PE32 (x86)") << "\n";

    uint32_t dataDirOffset = isPE32Plus ? 112 : 96;
    file.seekg(optionalHeaderStart + std::streamoff(dataDirOffset + 8 * 1), std::ios::beg);
    uint32_t importRVA = 0, importSize = 0;
    file.read(reinterpret_cast<char*>(&importRVA), sizeof(importRVA));
    file.read(reinterpret_cast<char*>(&importSize), sizeof(importSize));

    file.seekg(optionalHeaderStart + std::streamoff(sizeOfOptionalHeader), std::ios::beg);

    progressCallback(30);

    // --- Sections ---
    std::vector<SectionInfo> sections;
    sectionsOut << "\n--- Sections ---\n";
    for (uint16_t i = 0; i < numberOfSections; i++) {
        char name[9] = {0};
        file.read(name, 8);

        uint32_t virtualSize = 0, virtualAddress = 0, sizeOfRawData = 0, pointerToRawData = 0;
        file.read(reinterpret_cast<char*>(&virtualSize), sizeof(virtualSize));
        file.read(reinterpret_cast<char*>(&virtualAddress), sizeof(virtualAddress));
        file.read(reinterpret_cast<char*>(&sizeOfRawData), sizeof(sizeOfRawData));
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

        sectionsOut << name << "\tVSize: 0x" << std::hex << virtualSize
            << "\tVAddr: 0x" << virtualAddress
            << "\tRawSize: 0x" << sizeOfRawData << std::dec
            << "\tEntropy: " << entropy;
        if (entropy > 7.2) sectionsOut << "   [!] HIGH ENTROPY (possibly packed/encrypted)";
        sectionsOut << "\n";

        sections.push_back({std::string(name), virtualAddress, virtualSize, pointerToRawData});
        file.seekg(16, std::ios::cur);

        progressCallback(30 + (int)(30.0 * (i + 1) / numberOfSections));
    }

    result.sectionsReport = sectionsOut.str();

    // --- Imports ---
    if (importRVA == 0) {
        importsOut << "No import table found.\n";
        result.importsReport = importsOut.str();
        result.success = true;
        progressCallback(100);
        return result;
    }

    uint32_t descriptorOffset = rvaToOffset(importRVA, sections);
    int dllCount = 0;

    while (true) {
        file.seekg(descriptorOffset, std::ios::beg);

        uint32_t originalFirstThunk = 0, timeDateStamp = 0, forwarderChain = 0;
        uint32_t nameRVA = 0, firstThunk = 0;
        file.read(reinterpret_cast<char*>(&originalFirstThunk), sizeof(originalFirstThunk));
        file.read(reinterpret_cast<char*>(&timeDateStamp), sizeof(timeDateStamp));
        file.read(reinterpret_cast<char*>(&forwarderChain), sizeof(forwarderChain));
        file.read(reinterpret_cast<char*>(&nameRVA), sizeof(nameRVA));
        file.read(reinterpret_cast<char*>(&firstThunk), sizeof(firstThunk));

        if (originalFirstThunk == 0 && nameRVA == 0 && firstThunk == 0) break;

        uint32_t dllNameOffset = rvaToOffset(nameRVA, sections);
        file.seekg(dllNameOffset, std::ios::beg);
        std::string dllName = readCString(file);
        importsOut << "\n[DLL] " << dllName << "\n";

        uint32_t thunkRVA = (originalFirstThunk != 0) ? originalFirstThunk : firstThunk;
        uint32_t thunkOffset = rvaToOffset(thunkRVA, sections);
        uint32_t entrySize = isPE32Plus ? 8 : 4;

        while (true) {
            file.seekg(thunkOffset, std::ios::beg);
            bool isOrdinal = false;
            uint32_t nameEntryOffset = 0;

            if (isPE32Plus) {
                uint64_t entry = 0;
                file.read(reinterpret_cast<char*>(&entry), sizeof(entry));
                if (entry == 0) break;
                if (entry & 0x8000000000000000ULL) isOrdinal = true;
                else nameEntryOffset = rvaToOffset(static_cast<uint32_t>(entry & 0xFFFFFFFF), sections);
            } else {
                uint32_t entry = 0;
                file.read(reinterpret_cast<char*>(&entry), sizeof(entry));
                if (entry == 0) break;
                if (entry & 0x80000000) isOrdinal = true;
                else nameEntryOffset = rvaToOffset(entry, sections);
            }

            if (isOrdinal) {
                importsOut << "  (ordinal import, no name)\n";
            } else {
                file.seekg(nameEntryOffset + 2, std::ios::beg);
                std::string funcName = readCString(file);
                importsOut << "  " << funcName;
                if (isSuspicious(funcName)) importsOut << "   [!] SUSPICIOUS";
                importsOut << "\n";
            }
            thunkOffset += entrySize;
        }

        descriptorOffset += 20;
        dllCount++;
        int p = 60 + (dllCount * 3);
        if (p > 95) p = 95;
        progressCallback(p);
    }

    result.importsReport = importsOut.str();
    result.success = true;
    progressCallback(100);
    return result;
}
