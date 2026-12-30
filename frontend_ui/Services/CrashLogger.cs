using System;
using System.IO;
using System.Text;

namespace frontend_ui.Services
{
    public static class CrashLogger
    {
        private const long MaxLogBytes = 1024 * 1024;
        private static readonly object LogLock = new();

        public static string LogDirectory { get; } = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "BrankasFilePribadi",
            "logs");

        public static string LogFilePath { get; } = Path.Combine(LogDirectory, "crash.log");

        private static string BackupLogPath { get; } = Path.Combine(LogDirectory, "crash.old.log");

        public static void LogException(string source, Exception? ex)
        {
            string body = ex?.ToString() ?? "Detail exception tidak tersedia.";
            WriteEntry(source, body);
        }

        public static void LogMessage(string source, string message)
        {
            WriteEntry(source, message);
        }

        private static void WriteEntry(string source, string details)
        {
            lock (LogLock)
            {
                try
                {
                    Directory.CreateDirectory(LogDirectory);

                    if (File.Exists(LogFilePath))
                    {
                        var info = new FileInfo(LogFilePath);
                        if (info.Length >= MaxLogBytes)
                        {
                            File.Move(LogFilePath, BackupLogPath, overwrite: true);
                        }
                    }

                    string entry =
                        $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff}] [{source}]{Environment.NewLine}" +
                        $"{details}{Environment.NewLine}" +
                        $"------------------------------------------------------------{Environment.NewLine}";

                    File.AppendAllText(LogFilePath, entry, Encoding.UTF8);
                }
                catch
                {
                    // Kegagalan pencatatan log tidak boleh memicu error berantai.
                }
            }
        }
    }
}