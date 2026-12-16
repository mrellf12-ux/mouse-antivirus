using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;

namespace MouseAntivirus
{
    internal class HeuristicResult
    {
        public int Score { get; set; }
        public string ThreatName { get; set; }
        public List<string> Reasons { get; set; }
        public string Category { get; set; }

        public HeuristicResult()
        {
            Reasons = new List<string>();
            ThreatName = String.Empty;
            Category = "Suspicious";
        }
    }

    internal static class Heuristics
    {
        private static readonly Regex DoubleExtension = new Regex(
            @"\.(pdf|doc|docx|xls|xlsx|ppt|pptx|jpg|jpeg|png|gif|txt|rtf|zip|rar|7z|mp4|mp3|avi|mov|iso|html?|xml|csv)\.(exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|wsf|wsh|hta|lnk|msi|ps1)$",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        private static readonly Regex EncodedCommand = new Regex(
            @"(^|\s)-enc(odedcommand)?\s", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        private static readonly Regex Iex = new Regex(
            @"\biex\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        private static readonly Regex Base64Blob = new Regex(
            @"[A-Za-z0-9+/]{240,}={0,2}", RegexOptions.CultureInvariant);

        private static readonly string[] PeExtensions =
            { ".exe", ".dll", ".scr", ".sys", ".cpl", ".ocx", ".com", ".pif" };

        private static readonly string[] ScriptExtensions =
            { ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".bat", ".cmd", ".hta" };

        private static readonly string[] OfficeMacroExtensions =
            { ".docm", ".xlsm", ".pptm", ".dotm", ".xlam" };

        public static HeuristicResult Analyze(string path, long size, bool enableContent)
        {
            HeuristicResult result = new HeuristicResult();
            if (String.IsNullOrEmpty(path) || !File.Exists(path)) return result;

            string fileName = Path.GetFileName(path);
            string ext = Path.GetExtension(path).ToLowerInvariant();
            bool isPe = Array.IndexOf(PeExtensions, ext) >= 0;
            bool isScript = Array.IndexOf(ScriptExtensions, ext) >= 0;
            bool isOfficeMacro = Array.IndexOf(OfficeMacroExtensions, ext) >= 0;
            bool isExecutable = isPe || isScript || ext == ".msi" || ext == ".lnk";

            try
            {
                if (DoubleExtension.IsMatch(fileName))
                    Add(result, 45, "Двойное расширение маскирует исполняемый файл под документ", "Masquerade");

                if (fileName.IndexOf('\u202E') >= 0)
                    Add(result, 60, "В имени файла используется RTL-override (подмена видимого расширения)", "Masquerade");

                if (fileName.Trim().Length == 0)
                    Add(result, 15, "Пустое или служебное имя файла", "Suspicious");

                if (ext == ".scr")
                    Add(result, 10, "Экранная заставка Windows (.scr) — исполняемый файл", "Suspicious");

                if (size == 0 && isExecutable)
                    Add(result, 15, "Пустой исполняемый файл", "Suspicious");

                bool hidden = false;
                try
                {
                    FileAttributes attr = File.GetAttributes(path);
                    hidden = (attr & FileAttributes.Hidden) != 0;
                    if ((attr & FileAttributes.System) != 0 && isExecutable && !isPe)
                        Add(result, 10, "Скрытый системный атрибут у сценария", "Suspicion");
                }
                catch
                {
                }
                if (hidden && isExecutable)
                    Add(result, 15, "Скрытый исполняемый файл или сценарий", "Suspicion");

                string startup = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
                string commonStartup = Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup);
                if (isExecutable && (AppPaths.IsUnder(path, startup) || AppPaths.IsUnder(path, commonStartup)))
                    Add(result, 20, "Автозапуск: файл находится в папке Startup", "Persistence");

                string temp = Path.GetTempPath();
                if (isExecutable && AppPaths.IsUnder(path, temp))
                    Add(result, 10, "Исполняемый файл во временной папке", "Suspicion");

                bool motw = HasMarkOfTheWeb(path);
                if (motw && isExecutable)
                    Add(result, 10, "Файл загружен из интернета (Mark-of-the-Web)", "Download");

                bool masqueradeCandidate = !isPe && IsMasqueradeCandidate(ext);
                bool startsMz = masqueradeCandidate && HasMzHeader(path);
                if (size > 0 && (isPe || startsMz))
                    AnalyzePe(path, result, motw);

                if (size > 0 && isScript && enableContent)
                    AnalyzeScript(path, result, size);

                if (ext == ".lnk" && size > 0)
                    AnalyzeLnk(path, result);

                if (isOfficeMacro && size > 0)
                    AnalyzeOfficeMacro(path, result, motw);
            }
            catch (Exception ex)
            {
                Logger.Warn("Эвристика: " + path + ": " + ex.Message);
            }

            if (result.Score > 100) result.Score = 100;
            result.ThreatName = BuildThreatName(result);
            return result;
        }

        private static void AnalyzePe(string path, HeuristicResult result, bool motw)
        {
            byte[] data;
            try
            {
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete))
                {
                    int limit = (int)Math.Min(fs.Length, 1024 * 1024);
                    data = new byte[limit];
                    int read = 0;
                    while (read < limit)
                    {
                        int n = fs.Read(data, read, limit - read);
                        if (n <= 0) break;
                        read += n;
                    }
                    if (read != limit) Array.Resize(ref data, read);
                }
            }
            catch
            {
                return;
            }

            bool mz = data.Length >= 2 && data[0] == 0x4D && data[1] == 0x5A;
            string ext = Path.GetExtension(path).ToLowerInvariant();
            bool peExt = Array.IndexOf(PeExtensions, ext) >= 0;
            if (mz && !peExt)
            {
                Add(result, 55, "PE-исполняемый файл замаскирован под другой тип файла", "Masquerade");
            }
            if (!mz && peExt)
            {
                Add(result, 10, "Расширение исполняемого файла, но сигнатура MZ отсутствует", "Suspicion");
            }
            if (!mz) return;

            bool parsed = false;
            bool packed = false;
            bool wxSection = false;
            try
            {
                if (data.Length < 0x40) return;
                int peOffset = BitConverter.ToInt32(data, 0x3C);
                if (peOffset > 0 && peOffset + 24 < data.Length &&
                    data[peOffset] == 0x50 && data[peOffset + 1] == 0x45 &&
                    data[peOffset + 2] == 0 && data[peOffset + 3] == 0)
                {
                    int sections = BitConverter.ToUInt16(data, peOffset + 6);
                    int optSize = BitConverter.ToUInt16(data, peOffset + 20);
                    int secStart = peOffset + 24 + optSize;
                    parsed = true;
                    if (sections == 0)
                        Add(result, 15, "PE-файл без секций", "Suspicion");
                    if (sections > 96)
                        Add(result, 10, "Аномальное число PE-секций", "Suspicion");
                    for (int i = 0; i < sections && i < 96; i++)
                    {
                        int off = secStart + i * 40;
                        if (off + 40 > data.Length) break;
                        string name = Encoding.ASCII.GetString(data, off, 8).TrimEnd('\0').Trim();
                        uint chars = BitConverter.ToUInt32(data, off + 36);
                        if (IsPackerSection(name)) packed = true;
                        if ((chars & 0x20000000u) != 0 && (chars & 0x80000000u) != 0) wxSection = true;
                    }
                }
            }
            catch
            {
                parsed = false;
            }

            if (!parsed)
                Add(result, 10, "Повреждённая или нестандартная PE-структура", "Suspicion");
            if (packed)
                Add(result, 10, "PE-файл упакован (UPX/ASPack/MPRESS и подобное)", "Packed");
            if (wxSection)
                Add(result, 5, "Секция PE одновременно записываемая и исполняемая", "Suspicion");

            if (motw && !HasAuthenticode(path))
                Add(result, 10, "Загруженный из интернета PE-файл без цифровой подписи", "Download");
        }

        private static bool IsPackerSection(string name)
        {
            string n = name.ToLowerInvariant();
            return n.StartsWith("upx") || n.StartsWith("mpress") || n.StartsWith("aspack") ||
                   n.StartsWith(".aspack") || n.StartsWith("pec") || n.StartsWith("petite") ||
                   n.StartsWith("fsg") || n.StartsWith("mew") || n.StartsWith(".adata");
        }

        private static bool IsMasqueradeCandidate(string ext)
        {
            switch (ext)
            {
                case ".pdf":
                case ".doc":
                case ".docx":
                case ".xls":
                case ".xlsx":
                case ".ppt":
                case ".pptx":
                case ".jpg":
                case ".jpeg":
                case ".png":
                case ".gif":
                case ".txt":
                case ".rtf":
                case ".zip":
                case ".rar":
                case ".7z":
                case ".iso":
                case ".mp4":
                case ".mp3":
                case ".html":
                case ".htm":
                case ".xml":
                    return true;
                default:
                    return false;
            }
        }

        private static bool HasMzHeader(string path)
        {
            try
            {
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete))
                {
                    int a = fs.ReadByte();
                    int b = fs.ReadByte();
                    return a == 0x4D && b == 0x5A;
                }
            }
            catch
            {
                return false;
            }
        }

        private static bool HasAuthenticode(string path)
        {
            try
            {
                X509Certificate.CreateFromSignedFile(path);
                return true;
            }
            catch
            {
                return false;
            }
        }

        private static void AnalyzeScript(string path, HeuristicResult result, long size)
        {
            string text;
            try
            {
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete))
                using (StreamReader reader = new StreamReader(fs, Encoding.UTF8, true, 4096, true))
                {
                    char[] buffer = new char[512 * 1024];
                    int read = reader.Read(buffer, 0, buffer.Length);
                    text = new string(buffer, 0, read);
                }
            }
            catch
            {
                return;
            }
            if (String.IsNullOrEmpty(text)) return;

            string low = text.ToLowerInvariant();

            if (EncodedCommand.IsMatch(low))
                Add(result, 25, "PowerShell с параметром -EncodedCommand (обфускация)", "Script");
            if (low.IndexOf("frombase64string", StringComparison.Ordinal) >= 0)
                Add(result, 20, "Декодирование Base64 в сценарии", "Script");
            if (low.IndexOf("invoke-expression", StringComparison.Ordinal) >= 0 || Iex.IsMatch(low))
                Add(result, 20, "Выполнение динамически сформированного кода (Invoke-Expression/IEX)", "Script");
            if (low.IndexOf("downloadstring", StringComparison.Ordinal) >= 0 ||
                low.IndexOf("downloadfile", StringComparison.Ordinal) >= 0 ||
                low.IndexOf("downloaddata", StringComparison.Ordinal) >= 0)
                Add(result, 20, "Загрузка данных из сети в память или файл", "Download");
            if ((low.IndexOf("invoke-webrequest", StringComparison.Ordinal) >= 0 ||
                 low.IndexOf("start-bitstransfer", StringComparison.Ordinal) >= 0) &&
                low.IndexOf("-outfile", StringComparison.Ordinal) >= 0)
                Add(result, 10, "Скачивание файла через PowerShell/BITS", "Download");
            if (low.IndexOf("certutil", StringComparison.Ordinal) >= 0 &&
                low.IndexOf("urlcache", StringComparison.Ordinal) >= 0)
                Add(result, 30, "Certutil используется для загрузки файла из сети", "Download");
            if (low.IndexOf("bitsadmin", StringComparison.Ordinal) >= 0 &&
                low.IndexOf("transfer", StringComparison.Ordinal) >= 0)
                Add(result, 25, "BITS используется для загрузки файла", "Download");
            if (low.IndexOf("mshta", StringComparison.Ordinal) >= 0 &&
                (low.IndexOf("http", StringComparison.Ordinal) >= 0 ||
                 low.IndexOf("javascript:", StringComparison.Ordinal) >= 0))
                Add(result, 30, "Mshta запускает удалённый или JavaScript-код", "Script");
            if (low.IndexOf("regsvr32", StringComparison.Ordinal) >= 0 &&
                low.IndexOf("/i:http", StringComparison.Ordinal) >= 0)
                Add(result, 35, "Regsvr32 с удалённым URL (техника squiblydoo)", "Script");
            if (low.IndexOf("rundll32", StringComparison.Ordinal) >= 0 &&
                low.IndexOf("javascript:", StringComparison.Ordinal) >= 0)
                Add(result, 35, "Rundll32 запускает JavaScript", "Script");
            if (low.IndexOf("vssadmin", StringComparison.Ordinal) >= 0 &&
                low.IndexOf("delete", StringComparison.Ordinal) >= 0 &&
                low.IndexOf("shadows", StringComparison.Ordinal) >= 0)
                Add(result, 50, "Удаление теневых копий (типично для шифровальщиков)", "Ransom");
            if (low.IndexOf("wbadmin", StringComparison.Ordinal) >= 0 &&
                low.IndexOf("delete", StringComparison.Ordinal) >= 0 &&
                (low.IndexOf("catalog", StringComparison.Ordinal) >= 0 ||
                 low.IndexOf("backup", StringComparison.Ordinal) >= 0))
                Add(result, 45, "Удаление резервных копий (типично для шифровальщиков)", "Ransom");
            if (low.IndexOf("bcdedit", StringComparison.Ordinal) >= 0 &&
                (low.IndexOf("recoveryenabled", StringComparison.Ordinal) >= 0 ||
                 low.IndexOf("bootstatuspolicy", StringComparison.Ordinal) >= 0))
                Add(result, 35, "Отключение восстановления загрузчика", "Ransom");
            if (low.IndexOf("wevtutil", StringComparison.Ordinal) >= 0 &&
                low.IndexOf(" cl", StringComparison.Ordinal) >= 0)
                Add(result, 25, "Очистка журналов событий Windows", "DefenseEvasion");
            if (low.IndexOf("set-mppreference", StringComparison.Ordinal) >= 0 &&
                low.IndexOf("disable", StringComparison.Ordinal) >= 0)
                Add(result, 40, "Попытка отключить Microsoft Defender", "DefenseEvasion");
            if (low.IndexOf("add-mppreference", StringComparison.Ordinal) >= 0 &&
                low.IndexOf("exclusion", StringComparison.Ordinal) >= 0)
                Add(result, 35, "Добавление исключения в Microsoft Defender", "DefenseEvasion");
            if (low.IndexOf("amsiutils", StringComparison.Ordinal) >= 0 ||
                low.IndexOf("amsiinitfailed", StringComparison.Ordinal) >= 0)
                Add(result, 35, "Обход AMSI", "DefenseEvasion");
            if (low.IndexOf("mimikatz", StringComparison.Ordinal) >= 0)
                Add(result, 50, "Упоминание инструмента кражи учётных данных Mimikatz", "Script");
            if (low.IndexOf("schtasks", StringComparison.Ordinal) >= 0 &&
                low.IndexOf("/create", StringComparison.Ordinal) >= 0)
                Add(result, 15, "Создание задания в планировщике", "Persistence");
            if (low.IndexOf("currentversion\\run", StringComparison.Ordinal) >= 0)
                Add(result, 15, "Запись в автозапуск через реестр", "Persistence");
            if (low.IndexOf("windowstyle hidden", StringComparison.Ordinal) >= 0)
                Add(result, 10, "Скрытый запуск окна", "Suspicion");
            if (low.IndexOf("executionpolicy bypass", StringComparison.Ordinal) >= 0)
                Add(result, 10, "Обход политики выполнения PowerShell", "Suspicion");
            if (low.IndexOf("new-object net.webclient", StringComparison.Ordinal) >= 0 ||
                low.IndexOf("system.net.webclient", StringComparison.Ordinal) >= 0)
                Add(result, 15, "Использование WebClient для сетевых операций", "Download");
            if (Base64Blob.IsMatch(text))
                Add(result, 10, "Длинная Base64-строка в сценарии", "Script");
        }

        private static void AnalyzeLnk(string path, HeuristicResult result)
        {
            try
            {
                byte[] data = File.ReadAllBytes(path);
                if (data.Length > 2 * 1024 * 1024) Array.Resize(ref data, 2 * 1024 * 1024);
                string ascii = Encoding.ASCII.GetString(data).ToLowerInvariant();
                string uni = Encoding.Unicode.GetString(data).ToLowerInvariant();
                string both = ascii + "\n" + uni;
                bool remote = both.IndexOf("http://", StringComparison.Ordinal) >= 0 ||
                              both.IndexOf("https://", StringComparison.Ordinal) >= 0;
                bool shell = both.IndexOf("powershell", StringComparison.Ordinal) >= 0 ||
                             both.IndexOf("mshta", StringComparison.Ordinal) >= 0 ||
                             both.IndexOf("wscript", StringComparison.Ordinal) >= 0 ||
                             both.IndexOf("cmd.exe", StringComparison.Ordinal) >= 0;
                if (shell && remote)
                    Add(result, 35, "Ярлык запускает сценарий/команду с удалённым URL", "Script");
            }
            catch
            {
            }
        }

        private static void AnalyzeOfficeMacro(string path, HeuristicResult result, bool motw)
        {
            if (motw)
                Add(result, 15, "Документ с макросами загружен из интернета", "Download");
            try
            {
                byte[] data = File.ReadAllBytes(path);
                if (data.Length > 4 * 1024 * 1024) Array.Resize(ref data, 4 * 1024 * 1024);
                string ascii = Encoding.ASCII.GetString(data).ToLowerInvariant();
                bool auto = ascii.IndexOf("autoopen", StringComparison.Ordinal) >= 0 ||
                            ascii.IndexOf("document_open", StringComparison.Ordinal) >= 0 ||
                            ascii.IndexOf("workbook_open", StringComparison.Ordinal) >= 0;
                bool shell = ascii.IndexOf("createobject", StringComparison.Ordinal) >= 0 ||
                             ascii.IndexOf("shell", StringComparison.Ordinal) >= 0;
                if (auto && shell)
                    Add(result, 20, "Макрос автозапуска с созданием объектов/запуском команд", "Script");
            }
            catch
            {
            }
        }

        private static bool HasMarkOfTheWeb(string path)
        {
            try
            {
                string zonePath = path + ":Zone.Identifier";
                using (FileStream fs = new FileStream(zonePath, FileMode.Open, FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete))
                using (StreamReader reader = new StreamReader(fs, Encoding.UTF8, true))
                {
                    string text = reader.ReadToEnd();
                    return text.IndexOf("ZoneId=3", StringComparison.OrdinalIgnoreCase) >= 0 ||
                           text.IndexOf("ZoneId=4", StringComparison.OrdinalIgnoreCase) >= 0;
                }
            }
            catch
            {
                return false;
            }
        }

        private static void Add(HeuristicResult result, int points, string reason, string category)
        {
            result.Score += points;
            result.Reasons.Add(String.Format("+{0}: {1}", points, reason));
            if (points >= 35 || String.IsNullOrEmpty(result.Category) || result.Category == "Suspicious")
                result.Category = category;
        }

        private static string BuildThreatName(HeuristicResult result)
        {
            if (result.Score >= 70)
            {
                if (result.Category == "Ransom") return "HEUR:Ransom.Generic";
                if (result.Category == "Script") return "HEUR:Trojan.Script.Generic";
                if (result.Category == "Download") return "HEUR:Trojan.Downloader";
                if (result.Category == "DefenseEvasion") return "HEUR:Trojan.DefenseEvasion";
                if (result.Category == "Masquerade") return "HEUR:Masquerade.Generic";
                if (result.Category == "Persistence") return "HEUR:Persistence.Generic";
                if (result.Category == "Packed") return "HEUR:Packed.PE";
                return "HEUR:Trojan.Generic";
            }
            if (result.Category == "Masquerade") return "HEUR:Masquerade.Suspicious";
            return "HEUR:Suspicious.Generic";
        }
    }
}
