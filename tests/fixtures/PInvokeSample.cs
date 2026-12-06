// Fixture for tests/test_pinvoke.cpp. Rebuild with:
// csc /target:library /platform:anycpu /out:PInvokeSample.dll PInvokeSample.cs
using System;
using System.Runtime.InteropServices;

namespace PInvokeSample
{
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
    }
}
