// Fixture for tests/test_pinvoke.cpp. Rebuild both architectures with:
// csc /target:library /platform:anycpu /out:PInvokeSample.dll PInvokeSample.cs
// csc /target:library /platform:x86 /out:PInvokeSampleX86.dll PInvokeSample.cs
using System;
using System.Runtime.InteropServices;

namespace PInvokeSample
{
    // 4-byte int followed by a managed bool, which the marshaller widens to a 4-byte BOOL.
    [StructLayout(LayoutKind.Sequential)]
    public struct SampleInfo
    {
        public int Size;
        public bool Flag;
    }

    // Pointer-sized field: 4 bytes in an x86 process, 8 bytes in an x64 process.
    [StructLayout(LayoutKind.Sequential)]
    public struct PointerInfo
    {
        public IntPtr Handle;
    }

    public static class Native
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr GetModuleHandleW(string name);

        [DllImport("kernel32.dll", EntryPoint = "GetTickCount", ExactSpelling = true)]
        public static extern uint GetTickCount();

        [DllImport("kernel32.dll", EntryPoint = "DefinitelyMissingExport_XYZ")]
        public static extern int Missing(int value);

        [DllImport("sample_native.dll", CallingConvention = CallingConvention.Cdecl)]
        public static extern int add(int a, int b);

        [DllImport("kernel32.dll", EntryPoint = "#65535")]
        public static extern int MissingOrdinal();

        // Wrong case: the export exists as GetTickCount, and PE export lookup is case-sensitive.
        [DllImport("kernel32.dll", EntryPoint = "gettickcount", ExactSpelling = true)]
        public static extern uint LowerCaseTickCount();

        // Same native entry point as GetTickCount with a different signature.
        [DllImport("kernel32.dll", EntryPoint = "GetTickCount", ExactSpelling = true)]
        public static extern long DuplicateTickCount();

        [DllImport("sample_native.dll")]
        public static extern int UseSampleInfo(SampleInfo info);

        [DllImport("sample_native.dll")]
        public static extern int UsePointerInfo(PointerInfo info);

        // kernel32 forwards this to kernelbase, which forwards it to ntdll: a two hop chain.
        [DllImport("kernel32.dll")]
        public static extern void CloseThreadpool(IntPtr pool);
    }
}
