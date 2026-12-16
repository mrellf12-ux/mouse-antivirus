using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;

namespace MouseAntivirus
{
    internal static class CliRunner
    {
        public static int Run(CommandLine cli)
        {
            if (!cli.Silent) ConsoleBridge.Attach();
            AppConfig config = AppConfig.Load();
            SignatureStore signatures = new SignatureStore();
            signatures.Load();
            ScanEngine engine = new ScanEngine(signatures);
            QuarantineManager quarantine = new QuarantineManager(AppPaths.DataDir);

            List<string> roots = new List<string>();
            if (String.Equals(cli.Mode, "quick", StringComparison.OrdinalIgnoreCase))
                roots = ScanLocations.Quick();
            else if (String.Equals(cli.Mode, "full", StringComparison.OrdinalIgnoreCase))
                roots = ScanLocations.Full();
            else
            {
                string full = Path.GetFullPath(Environment.ExpandEnvironmentVariables(cli.ScanPath));
                if (!File.Exists(full) && !Directory.Exists(full))
                {
                    Logger.Error("Путь не найден: " + full);
                    if (!cli.Silent) ConsoleBridge.WriteLine("Путь не найден: " + full);
                    return 3;
                }
                roots.Add(full);
            }

            if (roots.Count == 0)
            {
                Logger.Error("Нет доступных папок для проверки.");
                return 3;
            }

            ScanOptions options = new ScanOptions();
            options.EnableHeuristics = config.EnableHeuristics;
            options.MaxFileSizeMb = config.MaxFileSizeMb;
            options.Exclusions = new List<string>(config.Exclusions);

            ConsoleBridge.WriteLine("Mouse Antivirus: проверка запущена. База " + signatures.Version);

            ActionProgress<ScanProgress> progress = new ActionProgress<ScanProgress>(delegate(ScanProgress p)
            {
                if (!cli.Silent && p.FilesScanned % 500 == 0)
                    ConsoleBridge.WriteLine(String.Format("Проверено файлов: {0}; найдено: {1}; подозрительно: {2}",
                        p.FilesScanned, p.Threats, p.Suspicious));
            });

            ActionProgress<ScanResult> detection = new ActionProgress<ScanResult>(delegate(ScanResult r)
            {
                if (cli.Quarantine && r.Verdict == Verdict.Malicious)
                {
                    bool allowed = r.DetectionSource == "Signature" || config.AutoQuarantineHeuristics;
                    if (allowed)
                    {
                        QuarantineEntry entry;
                        string error;
                        if (quarantine.Quarantine(r, out entry, out error))
                            r.Action = "В карантине";
                        else
                            r.Action = "Ошибка карантина: " + error;
                    }
                    else
                    {
                        r.Action = "Нужно решение пользователя";
                    }
                }
                else
                {
                    r.Action = "Обнаружено";
                }
                string line = String.Format("{0} | {1} | {2} | балл {3} | {4}",
                    r.VerdictText, r.ThreatName, r.FilePath, r.Score, r.Action);
                Logger.Threat(line);
                if (!cli.Silent) ConsoleBridge.WriteLine(line);
            });

            ScanReport report;
            try
            {
                report = engine.ScanPaths(roots, options, progress, detection, CancellationToken.None);
            }
            catch (Exception ex)
            {
                Logger.Error("CLI: " + ex.Message);
                if (!cli.Silent) ConsoleBridge.WriteLine("Ошибка: " + ex.Message);
                return 3;
            }

            string reportPath = cli.ReportPath;
            if (String.IsNullOrEmpty(reportPath))
            {
                AppPaths.Ensure();
                reportPath = Path.Combine(AppPaths.ReportsDir,
                    "scan-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".json");
            }
            try
            {
                string dir = Path.GetDirectoryName(Path.GetFullPath(reportPath));
                if (!String.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                File.WriteAllText(reportPath, JsonHelper.Serialize(report), new UTF8Encoding(false));
                Logger.Info("Отчёт сохранён: " + reportPath);
                if (!cli.Silent) ConsoleBridge.WriteLine("Отчёт: " + reportPath);
            }
            catch (Exception ex)
            {
                Logger.Error("Не удалось сохранить отчёт: " + ex.Message);
                if (!cli.Silent) ConsoleBridge.WriteLine("Не удалось сохранить отчёт: " + ex.Message);
            }

            if (!cli.Silent)
            {
                ConsoleBridge.WriteLine(String.Format(
                    "Готово. Файлов: {0}; опасно: {1}; подозрительно: {2}; ошибок: {3}; время: {4:F1} с.",
                    report.FilesScanned, report.Threats, report.Suspicious, report.Errors, report.DurationSeconds));
            }

            if (report.Threats > 0) return 2;
            if (report.Suspicious > 0) return 1;
            return 0;
        }
    }
}
