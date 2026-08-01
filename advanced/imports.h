#ifndef IMPORTS_H
#define IMPORTS_H

#include <fstream>
#include <vector>
#include "pe_types.h"

// Разбирает Import Table PE-файла и печатает найденные DLL и функции,
// помечая функции из списка "подозрительных" (см. imports.cpp).
//
// file        - уже открытый поток файла (позиция внутри будет меняться)
// importRVA   - RVA таблицы импортов (берётся из Data Directory[1])
// isPE32Plus  - true для x64 (PE32+), false для x86 (PE32)
// sections    - список секций файла, нужен для конвертации RVA -> offset
void parseImports(std::ifstream& file, uint32_t importRVA, bool isPE32Plus,
                   const std::vector<SectionInfo>& sections);

#endif
