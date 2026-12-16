using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace MouseAntivirus
{
    internal class AppConfig
    {
        public int Schema { get; set; }
        public bool RealtimeProtection { get; set; }
        public bool AutoQuarantineSignatures { get; set; }
        public bool AutoQuarantineHeuristics { get; set; }
        public bool LaunchAtStartup { get; set; }
        public bool MinimizeToTray { get; set; }
        public bool EnableHeuristics { get; set; }
        public int MaxFileSizeMb { get; set; }
        public List<string> Exclusions { get; set; }
        public DateTime LastScanAt { get; set; }

        public AppConfig()
        {
            Schema = 1;
            RealtimeProtection = true;
            AutoQuarantineSignatures = true;
            AutoQuarantineHeuristics = false;
            LaunchAtStartup = true;
            MinimizeToTray = true;
            EnableHeuristics = true;
            MaxFileSizeMb = 64;
            Exclusions = DefaultExclusions();
            LastScanAt = DateTime.MinValue;
        }

        public static AppConfig Load()
        {
            AppConfig config = null;
            try
            {
                if (File.Exists(AppPaths.ConfigPath))
                {
                    string json = File.ReadAllText(AppPaths.ConfigPath, Encoding.UTF8);
                    config = JsonHelper.Deserialize<AppConfig>(json);
                }
            }
            catch (Exception ex)
            {
                Logger.Warn("Не удалось загрузить настройки: " + ex.Message);
            }
            if (config == null) config = new AppConfig();
            config.Normalize();
            return config;
        }

        public void Normalize()
        {
            if (Schema <= 0) Schema = 1;
            if (MaxFileSizeMb < 1) MaxFileSizeMb = 1;
            if (MaxFileSizeMb > 4096) MaxFileSizeMb = 4096;
            if (Exclusions == null) Exclusions = new List<string>();

            List<string> clean = new List<string>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string raw in Exclusions)
            {
                if (String.IsNullOrEmpty(raw)) continue;
                string expanded = Environment.ExpandEnvironmentVariables(raw.Trim());
                if (expanded.Length == 0) continue;
                string full;
                try { full = Path.GetFullPath(expanded); }
                catch { continue; }
                if (seen.Add(full)) clean.Add(full);
            }
            string ownData = Path.GetFullPath(AppPaths.DataDir);
            if (seen.Add(ownData)) clean.Add(ownData);
            string ownInstall = Path.GetFullPath(AppPaths.InstallDir);
            if (seen.Add(ownInstall)) clean.Add(ownInstall);
            Exclusions = clean;
        }

        public void Save()
        {
            try
            {
                AppPaths.Ensure();
                string json = JsonHelper.Serialize(this);
                string tmp = AppPaths.ConfigPath + ".tmp";
                File.WriteAllText(tmp, json, new UTF8Encoding(false));
                if (File.Exists(AppPaths.ConfigPath)) File.Delete(AppPaths.ConfigPath);
                File.Move(tmp, AppPaths.ConfigPath);
            }
            catch (Exception ex)
            {
                Logger.Error("Не удалось сохранить настройки: " + ex.Message);
                throw;
            }
        }

        public static List<string> DefaultExclusions()
        {
            List<string> list = new List<string>();
            AddIf(list, Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "MouseAntivirus");
            AddIf(list, Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Microsoft\Edge");
            AddIf(list, Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Google\Chrome");
            AddIf(list, Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Mozilla\Firefox");
            AddIf(list, Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Packages");
            AddIf(list, Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), @"Code\Cache");
            AddIf(list, Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), @"Code\CachedData");
            AddIf(list, Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".cache");
            return list;
        }

        private static void AddIf(List<string> list, string root, string relative)
        {
            if (String.IsNullOrEmpty(root)) return;
            try
            {
                string path = Path.Combine(root, relative);
                if (path.IndexOf('*') >= 0 || path.IndexOf('?') >= 0 || Directory.Exists(path))
                    list.Add(path);
            }
            catch
            {
            }
        }
    }
}
