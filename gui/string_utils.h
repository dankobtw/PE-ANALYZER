#ifndef STRING_UTILS_H
#define STRING_UTILS_H

#include <string>

// Конвертеры между обычными строками (std::string, UTF-8) и
// "широкими" строками (std::wstring, UTF-16) - GUI на Windows работает
// с wstring, а логика анализа (ifstream и т.д.) - с обычным string.
std::string wstringToString(const std::wstring& wstr);
std::wstring stringToWstring(const std::string& str);

#endif
