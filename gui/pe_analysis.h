#ifndef PE_ANALYSIS_H
#define PE_ANALYSIS_H

#include <string>
#include <cstdint>

using ProgressCallback = void (*)(int);

// Результат анализа, разбитый по вкладкам GUI
struct AnalysisResult {
    std::string sectionsReport; // заголовки DOS/PE + таблица секций с энтропией
    std::string importsReport;  // список DLL и функций
    bool success = false;       // false - если файл не открылся или не PE
    uint64_t fileSizeBytes = 0; // размер файла на диске, для статус-бара
};

AnalysisResult analyzePE(const std::string& path, ProgressCallback progressCallback);

// Заменяет \n на \r\n - нужно для корректного отображения переносов строк
// в стандартном Windows Edit-контроле.
std::string fixLineEndings(const std::string& text);

#endif
