using System;
using System.Runtime.InteropServices;
using System.Text;

namespace MouseAntivirus
{
    internal static class ConsoleBridge
    {
        [DllImport("kernel32.dll")]
        private static extern bool AttachConsole(int processId);

        [DllImport("kernel32.dll")]
        private static extern bool AllocConsole();

        private static bool _ready;

        public static void Attach()
        {
            if (_ready) return;
            try
            {
                if (!AttachConsole(-1)) AllocConsole();
                Console.OutputEncoding = Encoding.UTF8;
                _ready = true;
            }
            catch
            {
            }
        }

        public static void WriteLine(string text)
        {
            if (!_ready) return;
            try { Console.WriteLine(text); }
            catch { }
        }
    }
}
