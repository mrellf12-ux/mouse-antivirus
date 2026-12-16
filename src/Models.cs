using System;
using System.Collections.Generic;

namespace MouseAntivirus
{
    public enum Verdict
    {
        Clean = 0,
        Suspicious = 1,
        Malicious = 2,
        Error = 3,
        Skipped = 4
    }

    public class ScanResult
    {
        public string FilePath { get; set; }
        public string FileName { get; set; }
        public long Size { get; set; }
        public string Sha256 { get; set; }
        public Verdict Verdict { get; set; }
        public string ThreatName { get; set; }
        public int Score { get; set; }
        public List<string> Reasons { get; set; }
        public string DetectionSource { get; set; }
        public string Action { get; set; }
        public string Error { get; set; }
        public DateTime Timestamp { get; set; }

        public ScanResult()
        {
            Reasons = new List<string>();
            Timestamp = DateTime.Now;
            Score = 0;
            Verdict = Verdict.Clean;
            DetectionSource = String.Empty;
            Action = String.Empty;
            FileName = String.Empty;
            FilePath = String.Empty;
            Sha256 = String.Empty;
            ThreatName = String.Empty;
            Error = String.Empty;
        }

        public string VerdictText
        {
            get
            {
                switch (Verdict)
                {
                    case Verdict.Malicious: return "Опасно";
                    case Verdict.Suspicious: return "Подозрительно";
                    case Verdict.Error: return "Ошибка";
                    case Verdict.Skipped: return "Пропущен";
                    default: return "Чисто";
                }
            }
        }

        public bool IsDetection
        {
            get { return Verdict == Verdict.Malicious || Verdict == Verdict.Suspicious; }
        }

        public string ReasonsText
        {
            get { return Reasons == null ? String.Empty : String.Join(Environment.NewLine, Reasons.ToArray()); }
        }
    }

    public class ScanProgress
    {
        public string CurrentPath { get; set; }
        public int FilesScanned { get; set; }
        public int Threats { get; set; }
        public int Suspicious { get; set; }
        public int Errors { get; set; }
        public int Skipped { get; set; }

        public ScanProgress()
        {
            CurrentPath = String.Empty;
        }
    }

    public class ScanReport
    {
        public DateTime Started { get; set; }
        public DateTime Finished { get; set; }
        public int FilesScanned { get; set; }
        public int Threats { get; set; }
        public int Suspicious { get; set; }
        public int Errors { get; set; }
        public int Skipped { get; set; }
        public List<string> Roots { get; set; }
        public List<ScanResult> Results { get; set; }
        public List<string> ErrorSamples { get; set; }
        public string EngineVersion { get; set; }
        public string SignatureVersion { get; set; }
        public bool Cancelled { get; set; }

        public ScanReport()
        {
            Roots = new List<string>();
            Results = new List<ScanResult>();
            ErrorSamples = new List<string>();
            EngineVersion = "1.0";
            SignatureVersion = String.Empty;
        }

        public double DurationSeconds
        {
            get
            {
                double seconds = (Finished - Started).TotalSeconds;
                return seconds < 0 ? 0 : seconds;
            }
        }
    }

    public class ScanOptions
    {
        public bool EnableHeuristics { get; set; }
        public bool IncludeSuspicious { get; set; }
        public int MaxFileSizeMb { get; set; }
        public List<string> Exclusions { get; set; }

        public ScanOptions()
        {
            EnableHeuristics = true;
            IncludeSuspicious = true;
            MaxFileSizeMb = 64;
            Exclusions = new List<string>();
        }
    }

    public class SignatureEntry
    {
        public string Sha256 { get; set; }
        public string Name { get; set; }
        public string Severity { get; set; }
        public string Description { get; set; }

        public SignatureEntry()
        {
            Sha256 = String.Empty;
            Name = String.Empty;
            Severity = "High";
            Description = String.Empty;
        }
    }

    public class SignatureDatabase
    {
        public int Schema { get; set; }
        public string Version { get; set; }
        public string Updated { get; set; }
        public string Publisher { get; set; }
        public List<SignatureEntry> Signatures { get; set; }

        public SignatureDatabase()
        {
            Schema = 1;
            Version = "0";
            Updated = String.Empty;
            Publisher = String.Empty;
            Signatures = new List<SignatureEntry>();
        }
    }

    public class QuarantineEntry
    {
        public string Id { get; set; }
        public string OriginalPath { get; set; }
        public string FileName { get; set; }
        public string Sha256 { get; set; }
        public string ThreatName { get; set; }
        public int Score { get; set; }
        public long Size { get; set; }
        public DateTime QuarantinedAt { get; set; }
        public Verdict Verdict { get; set; }

        public QuarantineEntry()
        {
            Id = String.Empty;
            OriginalPath = String.Empty;
            FileName = String.Empty;
            Sha256 = String.Empty;
            ThreatName = String.Empty;
            QuarantinedAt = DateTime.Now;
        }
    }
}
