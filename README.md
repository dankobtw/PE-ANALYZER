# PE-Analyzer

*[Читать на русском](README.ru.md)*

A hand-written C++ tool for statically analyzing Windows PE files (`.exe`/`.dll`) - reads the file's own bytes to show its structure, without executing any code from it.

Three versions are included, at different levels of depth:

## `simple/` - basic version

Reads:
- DOS header and PE signature validation
- Machine type (x86/x64) and number of sections
- Section table (name, virtual size/address, raw size)
- Shannon entropy per section (a rough packing/encryption indicator)

One single file, no dependencies beyond the standard library. Good starting point for understanding the PE format.

```powershell
g++ -o pe_analyzer_simple.exe pe_analyzer_simple.cpp
.\pe_analyzer_simple.exe C:\Windows\System32\notepad.exe
```

## `advanced/` - full console version

Everything from the simple version, plus:
- Import table parsing (which DLLs and functions the file uses)
- RVA-to-file-offset conversion
- PE32 (x86) vs PE32+ (x64) handling
- Flags a short list of functions commonly seen in malware (`CreateRemoteThread`, `WriteProcessMemory`, etc.)

Split into modules:
- `pe_types.h` - shared `SectionInfo` struct
- `imports.h` / `imports.cpp` - import table parsing, self-contained
- `PE.cpp` - main program, calls into the imports module

```powershell
g++ -o pe_analyzer.exe PE.cpp imports.cpp
.\pe_analyzer.exe C:\Windows\System32\notepad.exe
```

## `gui/` - graphical version

Same analysis engine as the advanced version, wrapped in a native Win32 GUI:
- "Open File..." dialog instead of command-line arguments
- Progress bar during analysis
- Separate **Sections** / **Imports** tabs
- Status bar showing the analyzed file's name and size
- High-entropy sections and suspicious imports are flagged inline in the output

Split into modules:
- `pe_types.h` - shared `SectionInfo` struct
- `pe_analysis.h` / `pe_analysis.cpp` - the analysis engine, no knowledge of the GUI
- `string_utils.h` / `string_utils.cpp` - UTF-8 / UTF-16 conversion helpers
- `main.cpp` - the Win32 window, controls, and event handling
- `resources.rc` / `app.manifest` - app icon and modern visual styles (Common Controls v6)

To build with an icon, add your own `app_icon.ico` next to `resources.rc`, then:

```powershell
windres resources.rc -O coff -o resources.o
g++ -o pe_gui.exe main.cpp pe_analysis.cpp string_utils.cpp resources.o -mwindows -lcomdlg32 -lcomctl32
```

Without an icon, skip the `windres` step:

```powershell
g++ -o pe_gui.exe main.cpp pe_analysis.cpp string_utils.cpp -mwindows -lcomdlg32 -lcomctl32
```

## Safety note

This tool only **reads** file bytes (`std::ifstream` in binary mode) - it never executes the analyzed file. Still, when analyzing real malware samples, always do so in an isolated environment (an offline VM with a clean snapshot), regardless of which tool is used.

## Limitations

- The suspicious-function list is a flat list, not a weighted/combined heuristic - a single match doesn't mean a file is malicious
- No export table, digital signature, or resource parsing yet
- No packer signature detection
