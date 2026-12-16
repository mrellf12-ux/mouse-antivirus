using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace MouseAntivirus
{
    internal class QuarantineManager
    {
        private static readonly byte[] Magic = Encoding.ASCII.GetBytes("MAVQ0001");
        private readonly object _sync = new object();
        private readonly string _dataDir;
        private readonly string _quarantineDir;
        private readonly string _keyPath;
        private byte[] _key;
        private byte[] _macKey;

        public QuarantineManager(string dataDir)
        {
            _dataDir = String.IsNullOrEmpty(dataDir) ? AppPaths.DataDir : dataDir;
            _quarantineDir = Path.Combine(_dataDir, "quarantine");
            _keyPath = Path.Combine(_dataDir, "quarantine.key");
            Directory.CreateDirectory(_quarantineDir);
            LoadOrCreateKey();
        }

        public string QuarantineDir { get { return _quarantineDir; } }

        private void LoadOrCreateKey()
        {
            try
            {
                if (File.Exists(_keyPath))
                {
                    byte[] protectedKey = File.ReadAllBytes(_keyPath);
                    _key = ProtectedData.Unprotect(protectedKey, null, DataProtectionScope.CurrentUser);
                    if (_key != null && _key.Length == 32)
                    {
                        _macKey = DeriveMacKey(_key);
                        return;
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.Error("Не удалось открыть ключ карантина: " + ex.Message);
                try
                {
                    string broken = _keyPath + ".unreadable-" + DateTime.Now.ToString("yyyyMMdd-HHmmss");
                    if (File.Exists(_keyPath)) File.Move(_keyPath, broken);
                }
                catch
                {
                }
            }

            using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
            {
                _key = new byte[32];
                rng.GetBytes(_key);
            }
            _macKey = DeriveMacKey(_key);
            byte[] protectedBytes = ProtectedData.Protect(_key, null, DataProtectionScope.CurrentUser);
            string tmp = _keyPath + ".tmp";
            File.WriteAllBytes(tmp, protectedBytes);
            if (File.Exists(_keyPath)) File.Delete(_keyPath);
            File.Move(tmp, _keyPath);
        }

        private static byte[] DeriveMacKey(byte[] key)
        {
            using (SHA256 sha = SHA256.Create())
                return sha.ComputeHash(Combine(key, Encoding.UTF8.GetBytes("MAV-QUARANTINE-MAC")));
        }

        public bool Quarantine(ScanResult result, out QuarantineEntry entry, out string error)
        {
            entry = null;
            error = String.Empty;
            if (result == null || String.IsNullOrEmpty(result.FilePath))
            {
                error = "Не указан файл.";
                return false;
            }

            lock (_sync)
            {
                string source = result.FilePath;
                if (!File.Exists(source))
                {
                    error = "Файл уже отсутствует.";
                    return false;
                }

                string id = Guid.NewGuid().ToString("N");
                string blobPath = Path.Combine(_quarantineDir, id + ".q");
                string metaPath = Path.Combine(_quarantineDir, id + ".json");
                string tempBlob = blobPath + ".tmp";
                try
                {
                    FileInfo fi = new FileInfo(source);
                    if (fi.Length > 512L * 1024L * 1024L)
                    {
                        error = "Файл больше 512 МБ — карантин не поддерживается.";
                        return false;
                    }
                    string hash = HashUtil.Sha256File(source);
                    EncryptFile(source, tempBlob);
                    if (File.Exists(blobPath)) File.Delete(blobPath);
                    File.Move(tempBlob, blobPath);

                    QuarantineEntry q = new QuarantineEntry();
                    q.Id = id;
                    q.OriginalPath = source;
                    q.FileName = Path.GetFileName(source);
                    q.Sha256 = hash;
                    q.ThreatName = result.ThreatName;
                    q.Score = result.Score;
                    q.Size = fi.Length;
                    q.QuarantinedAt = DateTime.Now;
                    q.Verdict = result.Verdict;

                    try
                    {
                        WriteMetadata(metaPath, q);
                    }
                    catch (Exception metaEx)
                    {
                        TryDelete(blobPath);
                        error = "Не удалось записать метаданные карантина: " + metaEx.Message;
                        return false;
                    }

                    try
                    {
                        File.Delete(source);
                    }
                    catch (Exception delEx)
                    {
                        TryDelete(metaPath);
                        TryDelete(blobPath);
                        error = "Не удалось удалить исходный файл: " + delEx.Message;
                        return false;
                    }

                    Logger.Info("В карантин: " + source + " -> " + blobPath);
                    entry = q;
                    return true;
                }
                catch (Exception ex)
                {
                    TryDelete(tempBlob);
                    TryDelete(blobPath);
                    error = ex.Message;
                    Logger.Error("Карантин: " + source + ": " + ex.Message);
                    return false;
                }
            }
        }

        public bool Restore(string id, out string restoredPath, out string error)
        {
            restoredPath = String.Empty;
            error = String.Empty;
            lock (_sync)
            {
                QuarantineEntry q;
                if (!TryReadEntry(id, out q))
                {
                    error = "Запись карантина не найдена.";
                    return false;
                }
                string blob = Path.Combine(_quarantineDir, id + ".q");
                if (!File.Exists(blob))
                {
                    error = "Файл карантина повреждён или удалён.";
                    return false;
                }

                string target = q.OriginalPath;
                string dir = Path.GetDirectoryName(target);
                if (String.IsNullOrEmpty(dir) || !Directory.Exists(dir))
                {
                    error = "Исходная папка больше не существует.";
                    return false;
                }
                if (File.Exists(target))
                {
                    string name = Path.GetFileNameWithoutExtension(target);
                    string ext = Path.GetExtension(target);
                    target = Path.Combine(dir, String.Format("{0}.restored-{1}{2}", name,
                        DateTime.Now.ToString("yyyyMMdd-HHmmss"), ext));
                }

                string temp = target + ".mav-restore-" + Guid.NewGuid().ToString("N");
                try
                {
                    DecryptFile(blob, temp);
                    if (File.Exists(target)) File.Delete(target);
                    File.Move(temp, target);
                    TryDelete(blob);
                    TryDelete(Path.Combine(_quarantineDir, id + ".json"));
                    restoredPath = target;
                    Logger.Info("Восстановлено из карантина: " + target);
                    return true;
                }
                catch (Exception ex)
                {
                    TryDelete(temp);
                    error = ex.Message;
                    Logger.Error("Восстановление: " + target + ": " + ex.Message);
                    return false;
                }
            }
        }

        public bool Delete(string id, out string error)
        {
            error = String.Empty;
            lock (_sync)
            {
                try
                {
                    TryDelete(Path.Combine(_quarantineDir, id + ".q"));
                    TryDelete(Path.Combine(_quarantineDir, id + ".json"));
                    Logger.Info("Удалено из карантина: " + id);
                    return true;
                }
                catch (Exception ex)
                {
                    error = ex.Message;
                    return false;
                }
            }
        }

        public List<QuarantineEntry> List()
        {
            List<QuarantineEntry> list = new List<QuarantineEntry>();
            lock (_sync)
            {
                try
                {
                    foreach (string meta in Directory.GetFiles(_quarantineDir, "*.json"))
                    {
                        try
                        {
                            QuarantineEntry q = JsonHelper.Deserialize<QuarantineEntry>(
                                File.ReadAllText(meta, Encoding.UTF8));
                            if (q != null && !String.IsNullOrEmpty(q.Id)) list.Add(q);
                        }
                        catch
                        {
                        }
                    }
                }
                catch (Exception ex)
                {
                    Logger.Warn("Список карантина: " + ex.Message);
                }
            }
            list.Sort(delegate(QuarantineEntry a, QuarantineEntry b)
            {
                return b.QuarantinedAt.CompareTo(a.QuarantinedAt);
            });
            return list;
        }

        private bool TryReadEntry(string id, out QuarantineEntry entry)
        {
            entry = null;
            string meta = Path.Combine(_quarantineDir, id + ".json");
            if (!File.Exists(meta)) return false;
            try
            {
                entry = JsonHelper.Deserialize<QuarantineEntry>(File.ReadAllText(meta, Encoding.UTF8));
                return entry != null;
            }
            catch
            {
                return false;
            }
        }

        private void WriteMetadata(string path, QuarantineEntry entry)
        {
            string json = JsonHelper.Serialize(entry);
            string tmp = path + ".tmp";
            File.WriteAllText(tmp, json, new UTF8Encoding(false));
            if (File.Exists(path)) File.Delete(path);
            File.Move(tmp, path);
        }

        private void EncryptFile(string source, string target)
        {
            byte[] iv;
            int cipherLength;
            long cipherStart;
            using (FileStream input = new FileStream(source, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete))
            using (FileStream output = new FileStream(target, FileMode.Create, FileAccess.Write, FileShare.None))
            using (Aes aes = Aes.Create())
            {
                aes.KeySize = 256;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.Key = _key;
                aes.GenerateIV();
                iv = aes.IV;
                output.Write(Magic, 0, Magic.Length);
                WriteInt(output, iv.Length);
                output.Write(iv, 0, iv.Length);

                cipherStart = output.Position;
                WriteInt(output, 0);
                using (CryptoStream cs = new CryptoStream(output, aes.CreateEncryptor(), CryptoStreamMode.Write, true))
                {
                    input.CopyTo(cs, 128 * 1024);
                    cs.FlushFinalBlock();
                }
                long end = output.Position;
                cipherLength = checked((int)(end - cipherStart - 4));
                output.Position = cipherStart;
                WriteInt(output, cipherLength);
                output.Position = end;
            }

            byte[] mac;
            using (FileStream read = new FileStream(target, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (HMACSHA256 hmac = new HMACSHA256(_macKey))
            {
                hmac.TransformBlock(iv, 0, iv.Length, null, 0);
                byte[] lengthBytes = BitConverter.GetBytes(cipherLength);
                hmac.TransformBlock(lengthBytes, 0, lengthBytes.Length, null, 0);
                read.Position = cipherStart + 4;
                byte[] buffer = new byte[128 * 1024];
                int remaining = cipherLength;
                while (remaining > 0)
                {
                    int n = read.Read(buffer, 0, Math.Min(buffer.Length, remaining));
                    if (n <= 0) throw new EndOfStreamException("Не удалось зашифровать файл.");
                    hmac.TransformBlock(buffer, 0, n, null, 0);
                    remaining -= n;
                }
                hmac.TransformFinalBlock(new byte[0], 0, 0);
                mac = hmac.Hash;
            }

            using (FileStream append = new FileStream(target, FileMode.Append, FileAccess.Write, FileShare.None))
            {
                append.Write(mac, 0, mac.Length);
                append.Flush();
            }
        }

        private void DecryptFile(string source, string target)
        {
            using (FileStream input = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (FileStream output = new FileStream(target, FileMode.Create, FileAccess.Write, FileShare.None))
            using (Aes aes = Aes.Create())
            {
                byte[] magic = new byte[Magic.Length];
                ReadExactly(input, magic, magic.Length);
                for (int i = 0; i < Magic.Length; i++)
                    if (magic[i] != Magic[i]) throw new InvalidDataException("Неверный формат карантина.");

                int ivLength = ReadInt(input);
                if (ivLength != 16) throw new InvalidDataException("Повреждён вектор карантина.");
                byte[] iv = new byte[ivLength];
                ReadExactly(input, iv, ivLength);
                int cipherLength = ReadInt(input);
                if (cipherLength <= 0 || cipherLength > 512 * 1024 * 1024)
                    throw new InvalidDataException("Повреждён размер данных карантина.");

                long cipherStart = input.Position;
                if (cipherStart + cipherLength + 32 > input.Length)
                    throw new InvalidDataException("Файл карантина обрезан.");

                byte[] expectedMac = new byte[32];
                input.Position = cipherStart + cipherLength;
                ReadExactly(input, expectedMac, 32);

                byte[] actualMac;
                using (HMACSHA256 hmac = new HMACSHA256(_macKey))
                {
                    hmac.TransformBlock(iv, 0, iv.Length, null, 0);
                    byte[] lengthBytes = BitConverter.GetBytes(cipherLength);
                    hmac.TransformBlock(lengthBytes, 0, lengthBytes.Length, null, 0);
                    input.Position = cipherStart;
                    byte[] buffer = new byte[128 * 1024];
                    int remaining = cipherLength;
                    while (remaining > 0)
                    {
                        int n = input.Read(buffer, 0, Math.Min(buffer.Length, remaining));
                        if (n <= 0) break;
                        hmac.TransformBlock(buffer, 0, n, null, 0);
                        remaining -= n;
                    }
                    hmac.TransformFinalBlock(new byte[0], 0, 0);
                    actualMac = hmac.Hash;
                }
                if (!FixedTimeEquals(expectedMac, actualMac))
                    throw new CryptographicException("HMAC карантина не совпадает: файл изменён.");

                aes.KeySize = 256;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.Key = _key;
                aes.IV = iv;
                input.Position = cipherStart;
                using (LimitedReadStream limited = new LimitedReadStream(input, cipherLength))
                using (CryptoStream cs = new CryptoStream(limited, aes.CreateDecryptor(), CryptoStreamMode.Read, true))
                {
                    cs.CopyTo(output, 128 * 1024);
                }
            }
        }

        private static bool FixedTimeEquals(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++) diff |= a[i] ^ b[i];
            return diff == 0;
        }

        private static void WriteInt(Stream stream, int value)
        {
            byte[] bytes = BitConverter.GetBytes(value);
            stream.Write(bytes, 0, bytes.Length);
        }

        private static int ReadInt(Stream stream)
        {
            byte[] bytes = new byte[4];
            ReadExactly(stream, bytes, 4);
            return BitConverter.ToInt32(bytes, 0);
        }

        private static void ReadExactly(Stream stream, byte[] buffer, int count)
        {
            int read = 0;
            while (read < count)
            {
                int n = stream.Read(buffer, read, count - read);
                if (n <= 0) throw new EndOfStreamException("Неожиданный конец файла.");
                read += n;
            }
        }

        private sealed class LimitedReadStream : Stream
        {
            private readonly Stream _inner;
            private long _remaining;

            public LimitedReadStream(Stream inner, long length)
            {
                _inner = inner;
                _remaining = length;
            }

            public override bool CanRead { get { return true; } }
            public override bool CanSeek { get { return false; } }
            public override bool CanWrite { get { return false; } }
            public override long Length { get { return _remaining; } }
            public override long Position
            {
                get { return 0; }
                set { throw new NotSupportedException(); }
            }

            public override int Read(byte[] buffer, int offset, int count)
            {
                if (_remaining <= 0) return 0;
                int want = (int)Math.Min((long)count, _remaining);
                int read = _inner.Read(buffer, offset, want);
                if (read > 0) _remaining -= read;
                return read;
            }

            public override void Flush() { }
            public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
            public override void SetLength(long value) { throw new NotSupportedException(); }
            public override void Write(byte[] buffer, int offset, int count) { throw new NotSupportedException(); }
        }

        private static byte[] Combine(byte[] a, byte[] b)
        {
            byte[] result = new byte[a.Length + b.Length];
            Buffer.BlockCopy(a, 0, result, 0, a.Length);
            Buffer.BlockCopy(b, 0, result, a.Length, b.Length);
            return result;
        }

        private static void TryDelete(string path)
        {
            try { if (File.Exists(path)) File.Delete(path); }
            catch { }
        }
    }
}
