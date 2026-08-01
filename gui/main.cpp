#include <windows.h>
#include <commdlg.h>
#include <commctrl.h>
#include <sstream>
#include "pe_analysis.h"
#include "string_utils.h"

#pragma comment(lib, "comctl32.lib")

#define ID_BUTTON_OPEN     1
#define ID_EDIT_OUTPUT     2
#define ID_PROGRESS        3
#define ID_BUTTON_SECTIONS 4
#define ID_BUTTON_IMPORTS  5
#define ID_STATUSBAR       6

HWND g_hEdit = NULL;
HWND g_hProgress = NULL;
HWND g_hStatusBar = NULL;
HWND g_hBtnSections = NULL;
HWND g_hBtnImports = NULL;

std::string g_sectionsText; 
std::string g_importsText;
int g_activeView = 0; // 0 = Sections, 1 = Imports

void updateProgress(int percent) {
    SendMessageW(g_hProgress, PBM_SETPOS, percent, 0);
    UpdateWindow(g_hProgress);
}

std::wstring openFileDialog(HWND hwnd) {
    wchar_t fileName[MAX_PATH] = L"";
    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = hwnd;
    ofn.lpstrFile = fileName;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrFilter = L"Executable Files\0*.exe;*.dll\0All Files\0*.*\0";
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    if (GetOpenFileNameW(&ofn)) return std::wstring(fileName);
    return L"";
}

std::wstring formatFileSize(uint64_t bytes) {
    std::wstringstream ss;
    if (bytes >= 1024 * 1024) {
        ss.precision(2);
        ss << std::fixed << (bytes / 1024.0 / 1024.0) << L" MB";
    } else {
        ss.precision(1);
        ss << std::fixed << (bytes / 1024.0) << L" KB";
    }
    return ss.str();
}

void showActiveView() {
    const std::string& text = (g_activeView == 0) ? g_sectionsText : g_importsText;
    SetWindowTextW(g_hEdit, stringToWstring(fixLineEndings(text)).c_str());
}

void runAnalysis(HWND hwnd, const std::wstring& path) {
    SendMessageW(g_hProgress, PBM_SETPOS, 0, 0);

    AnalysisResult result = analyzePE(wstringToString(path), updateProgress);
    g_sectionsText = result.sectionsReport;
    g_importsText = result.importsReport;
    g_activeView = 0;
    showActiveView();

    size_t slashPos = path.find_last_of(L"\\/");
    std::wstring fileName = (slashPos == std::wstring::npos) ? path : path.substr(slashPos + 1);

    std::wstring status = result.success
        ? (fileName + L"   |   " + formatFileSize(result.fileSizeBytes))
        : (fileName + L"   |   analysis failed");

    SendMessageW(g_hStatusBar, SB_SETTEXTW, 0, (LPARAM)status.c_str());
}

LRESULT CALLBACK WindowProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam) {
    switch (uMsg) {
        case WM_COMMAND:
            switch (LOWORD(wParam)) {
                case ID_BUTTON_OPEN: {
                    std::wstring path = openFileDialog(hwnd);
                    if (!path.empty()) runAnalysis(hwnd, path);
                    return 0;
                }
                case ID_BUTTON_SECTIONS:
                    g_activeView = 0;
                    showActiveView();
                    return 0;
                case ID_BUTTON_IMPORTS:
                    g_activeView = 1;
                    showActiveView();
                    return 0;
            }
            return 0;

        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;

        case WM_SIZE: {
            RECT rc;
            GetClientRect(hwnd, &rc);

            SendMessageW(g_hStatusBar, WM_SIZE, 0, 0);
            RECT statusRc;
            GetWindowRect(g_hStatusBar, &statusRc);
            int statusHeight = statusRc.bottom - statusRc.top;

            MoveWindow(g_hEdit, 10, 90, rc.right - 20, rc.bottom - 100 - statusHeight, TRUE);
            return 0;
        }
    }
    return DefWindowProc(hwnd, uMsg, wParam, lParam);
}

int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE, LPSTR, int nCmdShow) {
    InitCommonControls();

    WNDCLASSW wc = {};
    wc.lpfnWndProc = WindowProc;
    wc.hInstance = hInstance;
    wc.lpszClassName = L"PEAnalyzerGUI";
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hIcon = LoadIconW(hInstance, MAKEINTRESOURCEW(101));
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    RegisterClassW(&wc);

    HWND hwnd = CreateWindowExW(
        0, L"PEAnalyzerGUI", L"PE Analyzer",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 750, 550,
        NULL, NULL, hInstance, NULL
    );

    
    CreateWindowW(L"BUTTON", L"Open File...",
        WS_VISIBLE | WS_CHILD,
        10, 10, 120, 30,
        hwnd, (HMENU)ID_BUTTON_OPEN, hInstance, NULL);

    g_hProgress = CreateWindowExW(0, PROGRESS_CLASSW, NULL,
        WS_VISIBLE | WS_CHILD,
        140, 15, 580, 20,
        hwnd, (HMENU)ID_PROGRESS, hInstance, NULL);
    SendMessageW(g_hProgress, PBM_SETRANGE, 0, MAKELPARAM(0, 100));

    g_hBtnSections = CreateWindowW(L"BUTTON", L"Sections",
        WS_VISIBLE | WS_CHILD,
        10, 50, 120, 30,
        hwnd, (HMENU)ID_BUTTON_SECTIONS, hInstance, NULL);

    g_hBtnImports = CreateWindowW(L"BUTTON", L"Imports",
        WS_VISIBLE | WS_CHILD,
        140, 50, 120, 30,
        hwnd, (HMENU)ID_BUTTON_IMPORTS, hInstance, NULL);

    g_hEdit = CreateWindowW(L"EDIT", L"",
        WS_VISIBLE | WS_CHILD | WS_BORDER | ES_MULTILINE | ES_READONLY | WS_VSCROLL | ES_AUTOVSCROLL,
        10, 90, 710, 380,
        hwnd, (HMENU)ID_EDIT_OUTPUT, hInstance, NULL);

    HFONT hMonoFont = CreateFontW(16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        DEFAULT_QUALITY, FIXED_PITCH, L"Consolas");
    SendMessageW(g_hEdit, WM_SETFONT, (WPARAM)hMonoFont, TRUE);

    g_hStatusBar = CreateWindowExW(0, STATUSCLASSNAMEW, NULL,
        WS_VISIBLE | WS_CHILD | SBARS_SIZEGRIP,
        0, 0, 0, 0, hwnd, (HMENU)ID_STATUSBAR, hInstance, NULL);
    SendMessageW(g_hStatusBar, SB_SETTEXTW, 0, (LPARAM)L"No file loaded");

    ShowWindow(hwnd, nCmdShow);
    SendMessageW(hwnd, WM_SIZE, 0, 0);

    MSG msg = {};
    while (GetMessage(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }
    return 0;
}