using System;
using System.Collections.Generic;
using System.IO;

namespace MouseAntivirus
{
    internal static class ScanLocations
    {
        public static List<string> Quick()
        {
            List<string> roots = new List<string>();
            Add(roots, Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory));
            Add(roots, Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
            Add(roots, Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments));
            Add(roots, Path.GetTempPath());
            Add(roots, Environment.GetFolderPath(Environment.SpecialFolder.Startup));
            return roots;
        }

        public static List<string> Full()
        {
            List<string> roots = new List<string>();
            Add(roots, Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
            return roots;
        }

        private static void Add(List<string> list, string root)
        {
            Add(list, root, null);
        }

        private static void Add(List<string> list, string root, string child)
        {
            if (String.IsNullOrEmpty(root)) return;
            string path = String.IsNullOrEmpty(child) ? root : Path.Combine(root, child);
            try
            {
                if (!Directory.Exists(path) && !File.Exists(path)) return;
                string full = Path.GetFullPath(path);
                foreach (string existing in list)
                    if (String.Equals(existing, full, StringComparison.OrdinalIgnoreCase)) return;
                list.Add(full);
            }
            catch
            {
            }
        }
    }
}
