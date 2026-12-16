using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace MouseAntivirus
{
    internal class SignatureStore
    {
        private readonly object _sync = new object();
        private Dictionary<string, SignatureEntry> _index;
        private List<SignatureEntry> _entries;

        public string Version { get; private set; }
        public string Updated { get; private set; }
        public string LoadedFrom { get; private set; }
        public string LastError { get; private set; }
        public int Count { get { return _entries == null ? 0 : _entries.Count; } }

        public SignatureStore()
        {
            _index = new Dictionary<string, SignatureEntry>(StringComparer.OrdinalIgnoreCase);
            _entries = new List<SignatureEntry>();
            Version = "0";
            Updated = String.Empty;
            LoadedFrom = String.Empty;
            LastError = String.Empty;
        }

        public void Load()
        {
            lock (_sync)
            {
                string path = AppPaths.SignaturePath;
                SignatureDatabase db = null;
                LastError = String.Empty;
                try
                {
                    if (File.Exists(path))
                    {
                        string json = File.ReadAllText(path, Encoding.UTF8);
                        db = JsonHelper.Deserialize<SignatureDatabase>(json);
                        LoadedFrom = path;
                    }
                }
                catch (Exception ex)
                {
                    LastError = "Не удалось прочитать базу сигнатур: " + ex.Message;
                    Logger.Error(LastError);
                    db = null;
                }

                if (db == null)
                {
                    db = BuiltInDatabase();
                    LoadedFrom = "встроенная база (EICAR)";
                    if (String.IsNullOrEmpty(LastError))
                        LastError = "Файл signatures.json не найден — используется встроенная тестовая сигнатура.";
                }

                Dictionary<string, SignatureEntry> index =
                    new Dictionary<string, SignatureEntry>(StringComparer.OrdinalIgnoreCase);
                List<SignatureEntry> entries = new List<SignatureEntry>();
                if (db.Signatures != null)
                {
                    foreach (SignatureEntry entry in db.Signatures)
                    {
                        if (entry == null || !HashUtil.LooksLikeHex(entry.Sha256)) continue;
                        entry.Sha256 = entry.Sha256.ToLowerInvariant();
                        if (String.IsNullOrEmpty(entry.Name)) entry.Name = "Malware.Signature";
                        if (!index.ContainsKey(entry.Sha256))
                        {
                            index.Add(entry.Sha256, entry);
                            entries.Add(entry);
                        }
                    }
                }

                _index = index;
                _entries = entries;
                Version = String.IsNullOrEmpty(db.Version) ? "0" : db.Version;
                Updated = db.Updated ?? String.Empty;
            }
        }

        public bool Match(string sha256, out SignatureEntry entry)
        {
            entry = null;
            if (String.IsNullOrEmpty(sha256)) return false;
            lock (_sync)
            {
                return _index.TryGetValue(sha256, out entry);
            }
        }

        public List<SignatureEntry> Snapshot()
        {
            lock (_sync)
            {
                return new List<SignatureEntry>(_entries);
            }
        }

        public string Import(string sourcePath)
        {
            if (!File.Exists(sourcePath)) throw new FileNotFoundException("Файл базы не найден.", sourcePath);
            string json = File.ReadAllText(sourcePath, Encoding.UTF8);
            SignatureDatabase db = JsonHelper.Deserialize<SignatureDatabase>(json);
            if (db == null || db.Signatures == null)
                throw new InvalidDataException("Некорректный формат базы сигнатур.");

            int valid = 0;
            foreach (SignatureEntry e in db.Signatures)
                if (e != null && HashUtil.LooksLikeHex(e.Sha256)) valid++;
            if (valid == 0) throw new InvalidDataException("В базе нет ни одной корректной SHA-256 сигнатуры.");

            string target = AppPaths.SignaturePath;
            string targetDir = Path.GetDirectoryName(target);
            if (!String.IsNullOrEmpty(targetDir)) Directory.CreateDirectory(targetDir);
            if (File.Exists(target))
            {
                string backup = target + ".bak-" + DateTime.Now.ToString("yyyyMMdd-HHmmss");
                File.Copy(target, backup, true);
            }
            File.Copy(sourcePath, target, true);
            Load();
            return String.Format("Импортировано сигнатур: {0}. Версия базы: {1}.", Count, Version);
        }

        public static SignatureDatabase BuiltInDatabase()
        {
            SignatureDatabase db = new SignatureDatabase();
            db.Schema = 1;
            db.Version = "2026.12.07-builtin";
            db.Updated = "2026-12-07";
            db.Publisher = "Mouse Antivirus";
            db.Signatures.Add(new SignatureEntry
            {
                Sha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
                Name = "EICAR-Test-File",
                Severity = "High",
                Description = "Официальный тестовый файл EICAR. Безвреден; используется для проверки антивирусов."
            });
            return db;
        }
    }
}
