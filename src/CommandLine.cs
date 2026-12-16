using System;
using System.Collections.Generic;

namespace MouseAntivirus
{
    internal class CommandLine
    {
        public string Mode { get; set; }
        public string ScanPath { get; set; }
        public bool Silent { get; set; }
        public bool Quarantine { get; set; }
        public string ReportPath { get; set; }
        public string DbPath { get; set; }
        public string DataDir { get; set; }
        public bool StartTray { get; set; }
        public bool SelfTest { get; set; }
        public bool Help { get; set; }
        public string Error { get; set; }

        public bool IsCli
        {
            get { return SelfTest || !String.IsNullOrEmpty(Mode) || Help; }
        }

        public static CommandLine Parse(string[] args)
        {
            CommandLine cli = new CommandLine();
            if (args == null) return cli;
            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i];
                if (String.IsNullOrEmpty(a)) continue;
                switch (a.ToLowerInvariant())
                {
                    case "--scan":
                        if (i + 1 >= args.Length)
                        {
                            cli.Error = "После --scan нужен режим: quick, full или путь.";
                            break;
                        }
                        cli.Mode = args[++i];
                        if (!IsQuickOrFull(cli.Mode)) cli.ScanPath = cli.Mode;
                        break;
                    case "--quick":
                        cli.Mode = "quick";
                        break;
                    case "--full":
                        cli.Mode = "full";
                        break;
                    case "--silent":
                        cli.Silent = true;
                        break;
                    case "--quarantine":
                        cli.Quarantine = true;
                        break;
                    case "--report":
                        if (i + 1 < args.Length) cli.ReportPath = args[++i];
                        else cli.Error = "После --report нужен путь к файлу.";
                        break;
                    case "--db":
                        if (i + 1 < args.Length) cli.DbPath = args[++i];
                        else cli.Error = "После --db нужен путь к базе.";
                        break;
                    case "--data":
                        if (i + 1 < args.Length) cli.DataDir = args[++i];
                        else cli.Error = "После --data нужен путь к папке.";
                        break;
                    case "--tray":
                        cli.StartTray = true;
                        break;
                    case "--selftest":
                        cli.SelfTest = true;
                        break;
                    case "--help":
                    case "-h":
                    case "/?":
                        cli.Help = true;
                        break;
                    default:
                        if (!a.StartsWith("-") && String.IsNullOrEmpty(cli.Mode))
                        {
                            cli.Mode = "path";
                            cli.ScanPath = a;
                        }
                        else
                        {
                            cli.Error = "Неизвестный параметр: " + a;
                        }
                        break;
                }
            }
            if (cli.Mode == "path" && String.IsNullOrEmpty(cli.ScanPath))
                cli.Error = "Не указан путь для сканирования.";
            return cli;
        }

        private static bool IsQuickOrFull(string mode)
        {
            return String.Equals(mode, "quick", StringComparison.OrdinalIgnoreCase) ||
                   String.Equals(mode, "full", StringComparison.OrdinalIgnoreCase);
        }

        public static string Usage()
        {
            return
                "Mouse Antivirus 1.0\r\n\r\n" +
                "Графический режим:\r\n" +
                "  MouseAntivirus.exe\r\n" +
                "  MouseAntivirus.exe --tray\r\n\r\n" +
                "Сканирование:\r\n" +
                "  MouseAntivirus.exe --scan quick --silent --quarantine\r\n" +
                "  MouseAntivirus.exe --scan full --report C:\\scan.json\r\n" +
                "  MouseAntivirus.exe --scan \"C:\\Папка\"\r\n\r\n" +
                "Параметры:\r\n" +
                "  --scan quick|full|путь  режим проверки\r\n" +
                "  --silent                без окон и подсказок\r\n" +
                "  --quarantine            помещать найденное в карантин\r\n" +
                "  --report <файл>         сохранить JSON-отчёт\r\n" +
                "  --db <файл>             альтернативная база сигнатур\r\n" +
                "  --data <папка>          альтернативная папка данных\r\n" +
                "  --selftest              самопроверка движка\r\n" +
                "  --tray                  запуск свёрнутым в трей\r\n";
        }
    }
}
