using System;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;

namespace MouseAntivirus
{
    internal static class StartupManager
    {
        public static string ShortcutPath
        {
            get
            {
                string startup = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
                return Path.Combine(startup, "Mouse Antivirus.lnk");
            }
        }

        public static bool IsEnabled()
        {
            return File.Exists(ShortcutPath);
        }

        public static void SetEnabled(bool enabled)
        {
            if (!enabled)
            {
                if (File.Exists(ShortcutPath)) File.Delete(ShortcutPath);
                return;
            }

            string exe = Path.Combine(AppPaths.InstallDir, "MouseAntivirus.exe");
            if (!File.Exists(exe)) exe = Assembly.GetEntryAssembly().Location;
            string startup = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
            Directory.CreateDirectory(startup);

            Type shellType = Type.GetTypeFromProgID("WScript.Shell");
            if (shellType == null) throw new InvalidOperationException("Компонент WScript.Shell недоступен.");
            object shell = null;
            object shortcut = null;
            try
            {
                shell = Activator.CreateInstance(shellType);
                shortcut = shellType.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null,
                    shell, new object[] { ShortcutPath });
                Type linkType = shortcut.GetType();
                linkType.InvokeMember("TargetPath", BindingFlags.SetProperty, null, shortcut, new object[] { exe });
                linkType.InvokeMember("Arguments", BindingFlags.SetProperty, null, shortcut, new object[] { "--tray" });
                linkType.InvokeMember("WorkingDirectory", BindingFlags.SetProperty, null, shortcut,
                    new object[] { Path.GetDirectoryName(exe) });
                linkType.InvokeMember("Description", BindingFlags.SetProperty, null, shortcut,
                    new object[] { "Mouse Antivirus — защита в реальном времени" });
                linkType.InvokeMember("IconLocation", BindingFlags.SetProperty, null, shortcut,
                    new object[] { exe + ",0" });
                linkType.InvokeMember("Save", BindingFlags.InvokeMethod, null, shortcut, null);
            }
            finally
            {
                if (shortcut != null && Marshal.IsComObject(shortcut)) Marshal.ReleaseComObject(shortcut);
                if (shell != null && Marshal.IsComObject(shell)) Marshal.ReleaseComObject(shell);
            }
        }
    }
}
