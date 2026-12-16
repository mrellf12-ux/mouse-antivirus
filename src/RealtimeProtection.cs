using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Threading;

namespace MouseAntivirus
{
    internal class RealtimeProtection : IDisposable
    {
        private readonly ScanEngine _engine;
        private readonly AppConfig _config;
        private readonly QuarantineManager _quarantine;
        private readonly Action<ScanResult> _onThreat;
        private readonly List<FileSystemWatcher> _watchers = new List<FileSystemWatcher>();
        private readonly ConcurrentQueue<string> _queue = new ConcurrentQueue<string>();
        private readonly ConcurrentDictionary<string, DateTime> _pending =
            new ConcurrentDictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, DateTime> _recentAlerts =
            new ConcurrentDictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private readonly AutoResetEvent _signal = new AutoResetEvent(false);
        private readonly object _sync = new object();
        private Thread _worker;
        private volatile bool _running;

        public bool IsRunning { get { return _running; } }

        public RealtimeProtection(ScanEngine engine, AppConfig config, QuarantineManager quarantine,
            Action<ScanResult> onThreat)
        {
            _engine = engine;
            _config = config;
            _quarantine = quarantine;
            _onThreat = onThreat;
        }

        public void Start()
        {
            lock (_sync)
            {
                if (_running) return;
                _running = true;
                _worker = new Thread(WorkerLoop);
                _worker.IsBackground = true;
                _worker.Name = "MAV-Realtime";
                _worker.Start();

                AddWatcher(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), false);
                string downloads = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
                AddWatcher(downloads, true);
                AddWatcher(Path.GetTempPath(), true);
                AddWatcher(Environment.GetFolderPath(Environment.SpecialFolder.Startup), false);
                Logger.Info("Защита в реальном времени включена. Наблюдателей: " + _watchers.Count);
            }
        }

        public void Stop()
        {
            lock (_sync)
            {
                if (!_running) return;
                _running = false;
                foreach (FileSystemWatcher watcher in _watchers)
                {
                    try
                    {
                        watcher.EnableRaisingEvents = false;
                        watcher.Dispose();
                    }
                    catch
                    {
                    }
                }
                _watchers.Clear();
                _signal.Set();
                if (_worker != null)
                {
                    try { _worker.Join(2000); }
                    catch { }
                    _worker = null;
                }
                Logger.Info("Защита в реальном времени выключена.");
            }
        }

        private void AddWatcher(string path, bool includeSubdirectories)
        {
            if (String.IsNullOrEmpty(path) || !Directory.Exists(path)) return;
            try
            {
                FileSystemWatcher watcher = new FileSystemWatcher(path);
                watcher.IncludeSubdirectories = includeSubdirectories;
                watcher.Filter = "*.*";
                watcher.NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size;
                watcher.Created += OnChanged;
                watcher.Changed += OnChanged;
                watcher.Renamed += OnRenamed;
                watcher.Error += OnError;
                watcher.EnableRaisingEvents = true;
                _watchers.Add(watcher);
            }
            catch (Exception ex)
            {
                Logger.Warn("Наблюдатель " + path + ": " + ex.Message);
            }
        }

        private void OnChanged(object sender, FileSystemEventArgs e)
        {
            Queue(e.FullPath);
        }

        private void OnRenamed(object sender, RenamedEventArgs e)
        {
            Queue(e.FullPath);
        }

        private void OnError(object sender, ErrorEventArgs e)
        {
            Logger.Warn("Ошибка наблюдения за файлами: " + e.GetException().Message);
        }

        private void Queue(string path)
        {
            if (String.IsNullOrEmpty(path) || !_running) return;
            if (IsExcluded(path)) return;
            _pending[path] = DateTime.UtcNow;
            _queue.Enqueue(path);
            _signal.Set();
        }

        private void WorkerLoop()
        {
            while (_running)
            {
                try
                {
                    _signal.WaitOne(500);
                    if (!_running) break;
                    Thread.Sleep(700);

                    string path;
                    while (_queue.TryDequeue(out path))
                    {
                        DateTime seen;
                        if (!_pending.TryRemove(path, out seen)) continue;
                        double age = (DateTime.UtcNow - seen).TotalMilliseconds;
                        if (age < 800) Thread.Sleep((int)(800 - age));
                        if (!File.Exists(path) || IsExcluded(path)) continue;

                        DateTime lastAlert;
                        if (_recentAlerts.TryGetValue(path, out lastAlert) &&
                            (DateTime.UtcNow - lastAlert).TotalMinutes < 10)
                            continue;

                        ScanOptions options = new ScanOptions();
                        options.EnableHeuristics = _config.EnableHeuristics;
                        options.MaxFileSizeMb = _config.MaxFileSizeMb;
                        options.Exclusions = new List<string>(_config.Exclusions);
                        ScanResult result = _engine.ScanFile(path, options);
                        if (result == null || !result.IsDetection) continue;

                        bool shouldQuarantine =
                            (result.DetectionSource == "Signature" && _config.AutoQuarantineSignatures) ||
                            (result.DetectionSource == "Heuristic" && _config.AutoQuarantineHeuristics);

                        if (shouldQuarantine)
                        {
                            QuarantineEntry entry;
                            string error;
                            if (_quarantine.Quarantine(result, out entry, out error))
                                result.Action = "В карантине";
                            else
                            {
                                result.Action = "Карантин не удался";
                                Logger.Warn("Автокарантин: " + error);
                            }
                        }

                        _recentAlerts[path] = DateTime.UtcNow;
                        Logger.Threat("Real-time: " + result.ThreatName + " | " + path +
                                      " | " + result.VerdictText + " | " + result.Action);
                        if (_onThreat != null) _onThreat(result);
                    }
                }
                catch (Exception ex)
                {
                    Logger.Error("Real-time worker: " + ex.Message);
                    Thread.Sleep(1000);
                }
            }
        }

        private bool IsExcluded(string path)
        {
            try
            {
                if (AppPaths.IsUnder(path, AppPaths.DataDir) || AppPaths.IsUnder(path, AppPaths.InstallDir))
                    return true;
                foreach (string exclusion in _config.Exclusions)
                    if (!String.IsNullOrEmpty(exclusion) && AppPaths.IsUnder(path, exclusion)) return true;
            }
            catch
            {
            }
            return false;
        }

        public void Dispose()
        {
            Stop();
            _signal.Close();
        }
    }
}
