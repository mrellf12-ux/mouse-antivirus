using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Threading;

namespace MouseAntivirus
{
    internal class ScanEngine
    {
        private readonly SignatureStore _signatures;

        public ScanEngine(SignatureStore signatures)
        {
            _signatures = signatures;
        }

        public ScanReport ScanPaths(IEnumerable<string> roots, ScanOptions options,
            IProgress<ScanProgress> progress, IProgress<ScanResult> detection, CancellationToken token)
        {
            ScanReport report = new ScanReport();
            report.Started = DateTime.Now;
            report.SignatureVersion = _signatures.Version;
            ScanProgress current = new ScanProgress();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            Stopwatch clock = Stopwatch.StartNew();
            long lastReportMs = 0;
            int sinceReport = 0;

            Logger.Info("Начато сканирование. База: " + _signatures.Version);

            try
            {
                foreach (string root in roots)
                {
                    if (token.IsCancellationRequested) { report.Cancelled = true; break; }
                    if (String.IsNullOrEmpty(root)) continue;
                    report.Roots.Add(root);

                    foreach (string file in EnumerateFilesSafe(root, options, token))
                    {
                        if (token.IsCancellationRequested) { report.Cancelled = true; break; }
                        if (!seen.Add(file)) continue;

                        ScanResult result = ScanFile(file, options);
                        current.CurrentPath = file;
                        current.FilesScanned++;
                        switch (result.Verdict)
                        {
                            case Verdict.Malicious:
                                current.Threats++;
                                report.Threats++;
                                break;
                            case Verdict.Suspicious:
                                current.Suspicious++;
                                report.Suspicious++;
                                break;
                            case Verdict.Error:
                                current.Errors++;
                                report.Errors++;
                                if (report.ErrorSamples.Count < 50)
                                    report.ErrorSamples.Add(result.FilePath + ": " + result.Error);
                                break;
                            case Verdict.Skipped:
                                current.Skipped++;
                                report.Skipped++;
                                break;
                        }

                        if (result.IsDetection || result.Verdict == Verdict.Malicious)
                        {
                            report.Results.Add(result);
                            if (detection != null) detection.Report(result);
                            if (result.Verdict == Verdict.Malicious)
                                Logger.Threat(result.ThreatName + " | " + result.FilePath);
                            else
                                Logger.Warn(result.ThreatName + " | " + result.FilePath);
                        }

                        sinceReport++;
                        if (sinceReport >= 20 || clock.ElapsedMilliseconds - lastReportMs >= 300)
                        {
                            sinceReport = 0;
                            lastReportMs = clock.ElapsedMilliseconds;
                            if (progress != null) progress.Report(current);
                        }
                    }
                    if (report.Cancelled) break;
                }
            }
            catch (OperationCanceledException)
            {
                report.Cancelled = true;
            }
            catch (Exception ex)
            {
                report.Errors++;
                report.ErrorSamples.Add("Общая ошибка: " + ex.Message);
                Logger.Error("Сканирование прервано: " + ex.Message);
            }
            finally
            {
                report.Finished = DateTime.Now;
                report.FilesScanned = current.FilesScanned;
                if (progress != null) progress.Report(current);
                Logger.Info(String.Format("Сканирование завершено: файлов {0}, опасно {1}, подозрительно {2}, ошибок {3}, пропущено {4}, время {5:F1} с.",
                    report.FilesScanned, report.Threats, report.Suspicious, report.Errors, report.Skipped,
                    report.DurationSeconds));
            }
            return report;
        }

        public ScanResult ScanFile(string path, ScanOptions options)
        {
            ScanResult result = new ScanResult();
            result.FilePath = path;
            result.FileName = Path.GetFileName(path);
            result.Timestamp = DateTime.Now;

            try
            {
                FileInfo fi = new FileInfo(path);
                if (!fi.Exists)
                {
                    result.Verdict = Verdict.Error;
                    result.Error = "Файл не найден.";
                    return result;
                }
                result.Size = fi.Length;
                long maxBytes = (long)Math.Max(1, options.MaxFileSizeMb) * 1024L * 1024L;
                bool tooLarge = fi.Length > maxBytes;

                HeuristicResult heuristic = null;
                if (options.EnableHeuristics)
                {
                    try { heuristic = Heuristics.Analyze(path, fi.Length, true); }
                    catch (Exception hex) { Logger.Warn("Эвристика: " + path + ": " + hex.Message); }
                }

                if (!tooLarge)
                {
                    try
                    {
                        result.Sha256 = HashUtil.Sha256File(path);
                    }
                    catch (Exception ex)
                    {
                        if (heuristic == null || heuristic.Score < 45)
                        {
                            result.Verdict = Verdict.Error;
                            result.Error = "Не удалось прочитать: " + ex.Message;
                            return result;
                        }
                    }
                }

                SignatureEntry signature = null;
                if (!String.IsNullOrEmpty(result.Sha256))
                    _signatures.Match(result.Sha256, out signature);

                if (signature != null)
                {
                    result.Verdict = Verdict.Malicious;
                    result.Score = 100;
                    result.ThreatName = signature.Name;
                    result.DetectionSource = "Signature";
                    result.Reasons.Add("SHA-256 совпал с базой сигнатур: " + signature.Name);
                    if (!String.IsNullOrEmpty(signature.Description))
                        result.Reasons.Add(signature.Description);
                }
                else if (heuristic != null && heuristic.Score >= 70)
                {
                    result.Verdict = Verdict.Malicious;
                    result.Score = heuristic.Score;
                    result.ThreatName = heuristic.ThreatName;
                    result.DetectionSource = "Heuristic";
                    result.Reasons.AddRange(heuristic.Reasons);
                }
                else if (heuristic != null && heuristic.Score >= 45)
                {
                    result.Verdict = Verdict.Suspicious;
                    result.Score = heuristic.Score;
                    result.ThreatName = heuristic.ThreatName;
                    result.DetectionSource = "Heuristic";
                    result.Reasons.AddRange(heuristic.Reasons);
                }
                else if (tooLarge)
                {
                    result.Verdict = Verdict.Skipped;
                    result.Error = String.Format("Файл больше {0} МБ: хэш не вычислялся.", options.MaxFileSizeMb);
                }
                else
                {
                    result.Verdict = Verdict.Clean;
                }

                if (heuristic != null && heuristic.Score > 0 && result.Score < heuristic.Score)
                    result.Score = heuristic.Score;
            }
            catch (UnauthorizedAccessException)
            {
                result.Verdict = Verdict.Error;
                result.Error = "Нет доступа.";
            }
            catch (Exception ex)
            {
                result.Verdict = Verdict.Error;
                result.Error = ex.Message;
            }
            return result;
        }

        private IEnumerable<string> EnumerateFilesSafe(string root, ScanOptions options, CancellationToken token)
        {
            if (File.Exists(root))
            {
                if (!IsExcluded(root, options, root)) yield return root;
                yield break;
            }
            if (!Directory.Exists(root)) yield break;

            bool allowSystem = IsSystemPath(root);
            Stack<string> stack = new Stack<string>();
            stack.Push(root);

            while (stack.Count > 0)
            {
                token.ThrowIfCancellationRequested();
                string dir = stack.Pop();
                if (IsExcluded(dir, options, root)) continue;

                string[] files = null;
                try { files = Directory.GetFiles(dir); }
                catch (Exception ex) { Logger.Warn("Каталог недоступен: " + dir + ": " + ex.Message); }
                if (files != null)
                {
                    for (int i = 0; i < files.Length; i++)
                    {
                        token.ThrowIfCancellationRequested();
                        if (!IsExcluded(files[i], options, root)) yield return files[i];
                    }
                }

                string[] dirs = null;
                try { dirs = Directory.GetDirectories(dir); }
                catch (Exception ex) { Logger.Warn("Каталог недоступен: " + dir + ": " + ex.Message); }
                if (dirs == null) continue;
                for (int i = 0; i < dirs.Length; i++)
                {
                    string sub = dirs[i];
                    try
                    {
                        FileAttributes attr = File.GetAttributes(sub);
                        if ((attr & FileAttributes.ReparsePoint) != 0) continue;
                    }
                    catch
                    {
                        continue;
                    }
                    string name = Path.GetFileName(sub);
                    if (IsSkippedDirectoryName(name)) continue;
                    if (!allowSystem && IsSystemPath(sub)) continue;
                    stack.Push(sub);
                }
            }
        }

        private static bool IsSkippedDirectoryName(string name)
        {
            if (String.IsNullOrEmpty(name)) return false;
            string n = name.ToLowerInvariant();
            return n == "node_modules" || n == ".git" || n == ".svn" || n == "__pycache__" ||
                   n == "$recycle.bin" || n == "system volume information" ||
                   n == "cache" || n == "code cache" || n == "gpucache" ||
                   n == "shadercache" || n == "service worker" || n == "crashpad" ||
                   n == "winsxs" || n == "recovery";
        }

        private static bool IsSystemPath(string path)
        {
            string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            string pd = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            return AppPaths.IsUnder(path, win) || AppPaths.IsUnder(path, pf) ||
                   AppPaths.IsUnder(path, pf86) || AppPaths.IsUnder(path, pd);
        }

        private static bool IsExcluded(string path, ScanOptions options, string root)
        {
            if (String.IsNullOrEmpty(path)) return true;
            try
            {
                if (AppPaths.IsUnder(path, AppPaths.DataDir) || AppPaths.IsUnder(path, AppPaths.InstallDir))
                    return true;
            }
            catch
            {
            }
            if (options.Exclusions != null)
            {
                foreach (string exclusion in options.Exclusions)
                {
                    if (String.IsNullOrEmpty(exclusion)) continue;
                    if (AppPaths.IsUnder(path, exclusion)) return true;
                }
            }
            string name = Path.GetFileName(path);
            if (String.Equals(name, "pagefile.sys", StringComparison.OrdinalIgnoreCase) ||
                String.Equals(name, "hiberfil.sys", StringComparison.OrdinalIgnoreCase) ||
                String.Equals(name, "swapfile.sys", StringComparison.OrdinalIgnoreCase) ||
                String.Equals(name, "DumpStack.log.tmp", StringComparison.OrdinalIgnoreCase))
                return true;
            return false;
        }
    }
}
