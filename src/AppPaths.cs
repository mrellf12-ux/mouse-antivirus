using System;
using System.IO;

namespace MouseAntivirus
{
    internal static class AppPaths
    {
        private static string _dataDir;
        private static string _dbOverride;
        private static bool _configured;

        public static string InstallDir
        {
            get { return AppDomain.CurrentDomain.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar); }
        }

        public static string DataDir
        {
            get
            {
                if (String.IsNullOrEmpty(_dataDir))
                {
                    _dataDir = Path.Combine(
                        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                        "MouseAntivirus", "data");
                }
                return _dataDir;
            }
        }

        public static string QuarantineDir { get { return Path.Combine(DataDir, "quarantine"); } }
        public static string ReportsDir { get { return Path.Combine(DataDir, "reports"); } }
        public static string LogPath { get { return Path.Combine(DataDir, "events.log"); } }
        public static string ConfigPath { get { return Path.Combine(DataDir, "config.json"); } }
        public static string SelfTestPath { get { return Path.Combine(DataDir, "selftest.json"); } }

        public static string SignaturePath
        {
            get
            {
                if (!String.IsNullOrEmpty(_dbOverride)) return _dbOverride;
                string beside = Path.Combine(InstallDir, "signatures.json");
                if (File.Exists(beside)) return beside;
                return Path.Combine(DataDir, "signatures.json");
            }
        }

        public static void Configure(string dataDir, string dbPath)
        {
            if (!String.IsNullOrEmpty(dataDir))
                _dataDir = Path.GetFullPath(Environment.ExpandEnvironmentVariables(dataDir));
            _dbOverride = String.IsNullOrEmpty(dbPath)
                ? null
                : Path.GetFullPath(Environment.ExpandEnvironmentVariables(dbPath));
            _configured = true;
            Ensure();
        }

        public static void Ensure()
        {
            try
            {
                Directory.CreateDirectory(DataDir);
                Directory.CreateDirectory(QuarantineDir);
                Directory.CreateDirectory(ReportsDir);
            }
            catch
            {
                // Папка данных может быть недоступна — приложение сообщит об этом выше.
            }
            if (!_configured)
            {
                _configured = true;
            }
        }

        public static bool IsUnder(string path, string root)
        {
            if (String.IsNullOrEmpty(path) || String.IsNullOrEmpty(root)) return false;
            string p = Path.GetFullPath(path).TrimEnd(Path.DirectorySeparatorChar);
            string r = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar);
            if (p.Equals(r, StringComparison.OrdinalIgnoreCase)) return true;
            return p.StartsWith(r + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
        }
    }
}
