using System;
using System.Threading;
using System.Windows.Forms;

namespace MouseAntivirus
{
    internal static class Program
    {
        [STAThread]
        private static int Main(string[] args)
        {
            CommandLine cli = CommandLine.Parse(args);
            if (cli.Help)
            {
                if (cli.Silent) Logger.Info(CommandLine.Usage());
                else MessageBox.Show(CommandLine.Usage(), "Mouse Antivirus",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return 0;
            }
            if (!String.IsNullOrEmpty(cli.Error))
            {
                MessageBox.Show(cli.Error + Environment.NewLine + Environment.NewLine + CommandLine.Usage(),
                    "Mouse Antivirus", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return 2;
            }

            try
            {
                AppPaths.Configure(cli.DataDir, cli.DbPath);
            }
            catch (Exception ex)
            {
                MessageBox.Show("Не удалось подготовить папку данных: " + ex.Message,
                    "Mouse Antivirus", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 3;
            }

            if (cli.SelfTest) return SelfTest.Run();
            if (cli.IsCli) return CliRunner.Run(cli);

            bool createdNew;
            using (Mutex mutex = new Mutex(true, "MouseAntivirus.SingleInstance", out createdNew))
            {
                if (!createdNew)
                {
                    MessageBox.Show("Mouse Antivirus уже запущен. Найдите значок щита в области уведомлений.",
                        "Mouse Antivirus", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return 0;
                }

                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
                Application.ThreadException += delegate(object sender, ThreadExceptionEventArgs e)
                {
                    Logger.Error("GUI: " + e.Exception);
                    MessageBox.Show("Произошла ошибка: " + e.Exception.Message,
                        "Mouse Antivirus", MessageBoxButtons.OK, MessageBoxIcon.Error);
                };
                AppDomain.CurrentDomain.UnhandledException += delegate(object sender, UnhandledExceptionEventArgs e)
                {
                    Logger.Error("Необработанная ошибка: " + e.ExceptionObject);
                };

                Logger.Info("Запуск Mouse Antivirus 1.0");
                try
                {
                    Application.Run(new MainForm(cli));
                }
                catch (Exception ex)
                {
                    Logger.Error("Критическая ошибка: " + ex);
                    MessageBox.Show("Критическая ошибка: " + ex.Message,
                        "Mouse Antivirus", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return 3;
                }
                finally
                {
                    try { mutex.ReleaseMutex(); }
                    catch { }
                }
            }
            return 0;
        }
    }
}
