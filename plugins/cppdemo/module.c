/* RangeForge C++ (C) native module example.
 * Contract: export rangeforge_run(const char* jsonArgs) -> const char* (UTF-8).
 * RangeForge passes the tool's form values as a JSON string and shows the returned text.
 *
 * Cross-compile a Windows x64 DLL on Kali (mingw):
 *   x86_64-w64-mingw32-gcc -shared -o rangeforge_demo.dll module.c
 * or on Windows with MSVC:
 *   cl /LD module.c /Fe:rangeforge_demo.dll
 *
 * Then set the manifest runner to "cpp-dll", entry to the .dll, export to the function
 * name. cpp-dll tools run in-process (local, x64) — this is how you port a Python tool
 * to C++ while keeping the same UI/manifest.
 */
#include <stdio.h>
#include <string.h>

__declspec(dllexport) const char* rangeforge_run(const char* args) {
    static char buf[4096];
    snprintf(buf, sizeof(buf),
             "C++ module got %d bytes of JSON: %s",
             (int)strlen(args ? args : ""), args ? args : "(null)");
    return buf;
}
