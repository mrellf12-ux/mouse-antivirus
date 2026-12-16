using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace MouseAntivirus
{
    internal static class Logger
    {
        private static readonly object Sync = new object();
        private static readonly Encoding Utf8 = new UTF8Encoding(false);

        public static void Info(string message) { Write("INFO", message); }
        public static void Warn(string message) { Write("WARN", message); }
        public static void Error(string message) { Write("ERROR", message); }

        public static void Threat(string message)
        {
            Write("THREAT", message);
        }

        public static void Write(string level, string message)
        {
            try
            {
                lock (Sync)
                {
                    AppPaths.Ensure();
                    RotateIfNeeded();
                    string line = String.Format("{0:yyyy-MM-dd HH:mm:ss} [{1}] {2}{3}",
                        DateTime.Now, level, Clean(message), Environment.NewLine);
                    File.AppendAllText(AppPaths.LogPath, line, Utf8);
                }
            }
            catch
            {
                // Журнал не должен ломать сканирование.
            }
        }

        private static void RotateIfNeeded()
        {
            try
            {
                FileInfo fi = new FileInfo(AppPaths.LogPath);
                if (!fi.Exists || fi.Length < 4L * 1024 * 1024) return;
                string old = AppPaths.LogPath + ".1";
                if (File.Exists(old)) File.Delete(old);
                File.Move(AppPaths.LogPath, old);
            }
            catch
            {
            }
        }

        private static string Clean(string s)
        {
            if (s == null) return String.Empty;
            return s.Replace("\r", " ").Replace("\n", " ").Replace("\t", " ");
        }

        public static List<string> ReadRecent(int maxLines)
        {
            List<string> result = new List<string>();
            try
            {
                if (!File.Exists(AppPaths.LogPath)) return result;
                string[] lines = File.ReadAllLines(AppPaths.LogPath, Encoding.UTF8);
                int start = Math.Max(0, lines.Length - maxLines);
                for (int i = start; i < lines.Length; i++) result.Add(lines[i]);
            }
            catch (Exception ex)
            {
                result.Add("Не удалось прочитать журнал: " + ex.Message);
            }
            return result;
        }

        public static void Clear()
        {
            try
            {
                lock (Sync)
                {
                    if (File.Exists(AppPaths.LogPath)) File.WriteAllText(AppPaths.LogPath, String.Empty, Utf8);
                }
            }
            catch
            {
            }
        }
    }
}
