using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace MouseAntivirus
{
    internal static class HashUtil
    {
        public static string Sha256Hex(byte[] data)
        {
            using (SHA256 sha = SHA256.Create())
                return ToHex(sha.ComputeHash(data));
        }

        public static string Sha256Hex(string text)
        {
            return Sha256Hex(Encoding.UTF8.GetBytes(text));
        }

        public static string Sha256File(string path)
        {
            Exception last = null;
            for (int attempt = 0; attempt < 3; attempt++)
            {
                try
                {
                    using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                        FileShare.ReadWrite | FileShare.Delete, 128 * 1024, FileOptions.SequentialScan))
                    using (SHA256 sha = SHA256.Create())
                    {
                        byte[] hash = sha.ComputeHash(fs);
                        return ToHex(hash);
                    }
                }
                catch (IOException ex)
                {
                    last = ex;
                    Thread.Sleep(120);
                }
                catch (UnauthorizedAccessException ex)
                {
                    last = ex;
                    Thread.Sleep(60);
                }
            }
            if (last != null) throw last;
            throw new IOException("Не удалось прочитать файл.");
        }

        public static string ToHex(byte[] bytes)
        {
            StringBuilder sb = new StringBuilder(bytes.Length * 2);
            for (int i = 0; i < bytes.Length; i++) sb.Append(bytes[i].ToString("x2"));
            return sb.ToString();
        }

        public static bool LooksLikeHex(string value)
        {
            if (String.IsNullOrEmpty(value) || value.Length != 64) return false;
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
                if (!ok) return false;
            }
            return true;
        }
    }
}
