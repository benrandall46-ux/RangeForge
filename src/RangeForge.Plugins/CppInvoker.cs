using System.Runtime.InteropServices;
using System.Text;

namespace RangeForge.Plugins;

/// <summary>
/// Loads a native C/C++ module DLL and calls its exported entry point. Contract:
/// <code>extern "C" __declspec(dllexport) const char* rangeforge_run(const char* jsonArgs);</code>
/// The module receives a UTF-8 JSON string of the tool's form values and returns a
/// UTF-8 string (its output). Runs in-process (x64) — this is how a Python tool can be
/// re-implemented in C++ while keeping the same UI and manifest.
/// </summary>
public static class CppInvoker
{
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate IntPtr RunDelegate(IntPtr jsonArgsUtf8);

    public static string Invoke(string dllPath, string export, string jsonArgs)
    {
        if (!File.Exists(dllPath)) throw new FileNotFoundException("C++ module not found.", dllPath);

        var lib = NativeLibrary.Load(dllPath);
        try
        {
            if (!NativeLibrary.TryGetExport(lib, export, out var fnPtr))
                throw new EntryPointNotFoundException($"Export '{export}' not found in {Path.GetFileName(dllPath)}.");
            var fn = Marshal.GetDelegateForFunctionPointer<RunDelegate>(fnPtr);

            var bytes = Encoding.UTF8.GetBytes(jsonArgs + "\0");
            var argPtr = Marshal.AllocHGlobal(bytes.Length);
            try
            {
                Marshal.Copy(bytes, 0, argPtr, bytes.Length);
                var resPtr = fn(argPtr);
                return resPtr == IntPtr.Zero ? "" : (Marshal.PtrToStringUTF8(resPtr) ?? "");
            }
            finally { Marshal.FreeHGlobal(argPtr); }
        }
        finally { NativeLibrary.Free(lib); }
    }
}
