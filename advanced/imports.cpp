#include "imports.h"
#include <iostream>

// --- Список функций, которые часто встречаются у малвари ---
// (используется только внутри этого файла, наружу не выставляется)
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

// Переводит RVA (Relative Virtual Address) в реальное смещение в файле
static uint32_t rvaToOffset(uint32_t rva, const std::vector<SectionInfo>& sections) {
    for (const auto& sec : sections) {
        if (rva >= sec.virtualAddress && rva < sec.virtualAddress + sec.virtualSize) {
            uint32_t delta = rva - sec.virtualAddress;
            return sec.pointerToRawData + delta;
        }
    }
    return 0;
}

// Читает null-terminated ASCII строку с текущей позиции файла
static std::string readCString(std::ifstream& file) {
    std::string result;
    char c;
    while (file.get(c) && c != '\0') {
        result += c;
    }
    return result;
}

// Читает одну запись из массива функций (thunk) по заданному смещению.
// Возвращает false, если это была "нулевая" запись (конец списка).
static bool readThunkEntry(std::ifstream& file, uint32_t thunkOffset, bool isPE32Plus,
                            const std::vector<SectionInfo>& sections) {
    file.seekg(thunkOffset, std::ios::beg);

    if (isPE32Plus) {
        uint64_t entry = 0;
        file.read(reinterpret_cast<char*>(&entry), sizeof(entry));
        if (entry == 0) return false;

        if (entry & 0x8000000000000000ULL) {
            std::cout << "  (ordinal import, no name)\n";
        } else {
            uint32_t nameEntryOffset = rvaToOffset(static_cast<uint32_t>(entry & 0xFFFFFFFF), sections);
            file.seekg(nameEntryOffset + 2, std::ios::beg); // пропускаем Hint (2 байта)
            std::string funcName = readCString(file);
            std::cout << "  " << funcName;
            if (isSuspicious(funcName)) std::cout << "   [!] SUSPICIOUS";
            std::cout << "\n";
        }
    } else {
        uint32_t entry = 0;
        file.read(reinterpret_cast<char*>(&entry), sizeof(entry));
        if (entry == 0) return false;

        if (entry & 0x80000000) {
            std::cout << "  (ordinal import, no name)\n";
        } else {
            uint32_t nameEntryOffset = rvaToOffset(entry, sections);
            file.seekg(nameEntryOffset + 2, std::ios::beg);
            std::string funcName = readCString(file);
            std::cout << "  " << funcName;
            if (isSuspicious(funcName)) std::cout << "   [!] SUSPICIOUS";
            std::cout << "\n";
        }
    }
    return true;
}

void parseImports(std::ifstream& file, uint32_t importRVA, bool isPE32Plus,
                   const std::vector<SectionInfo>& sections) {
    if (importRVA == 0) {
        std::cout << "\nNo import table found.\n";
        return;
    }

    uint32_t descriptorOffset = rvaToOffset(importRVA, sections);
    std::cout << "\n--- Imports ---\n";

    while (true) {
        file.seekg(descriptorOffset, std::ios::beg);

        uint32_t originalFirstThunk = 0, timeDateStamp = 0, forwarderChain = 0;
        uint32_t nameRVA = 0, firstThunk = 0;
        file.read(reinterpret_cast<char*>(&originalFirstThunk), sizeof(originalFirstThunk));
        file.read(reinterpret_cast<char*>(&timeDateStamp), sizeof(timeDateStamp));
        file.read(reinterpret_cast<char*>(&forwarderChain), sizeof(forwarderChain));
        file.read(reinterpret_cast<char*>(&nameRVA), sizeof(nameRVA));
        file.read(reinterpret_cast<char*>(&firstThunk), sizeof(firstThunk));

        // Дескрипторы заканчиваются полностью нулевой записью
        if (originalFirstThunk == 0 && nameRVA == 0 && firstThunk == 0) break;

        uint32_t dllNameOffset = rvaToOffset(nameRVA, sections);
        file.seekg(dllNameOffset, std::ios::beg);
        std::string dllName = readCString(file);
        std::cout << "\n[DLL] " << dllName << "\n";

        uint32_t thunkRVA = (originalFirstThunk != 0) ? originalFirstThunk : firstThunk;
        uint32_t thunkOffset = rvaToOffset(thunkRVA, sections);
        uint32_t entrySize = isPE32Plus ? 8 : 4;

        while (readThunkEntry(file, thunkOffset, isPE32Plus, sections)) {
            thunkOffset += entrySize;
        }

        descriptorOffset += 20; // размер одного IMAGE_IMPORT_DESCRIPTOR
    }
}
