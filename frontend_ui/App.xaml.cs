using System;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Threading;
using frontend_ui.Services;

namespace frontend_ui
{
    public partial class App : Application
    {
        protected override void OnStartup(StartupEventArgs e)
        {
            DispatcherUnhandledException += OnDispatcherUnhandledException;
            AppDomain.CurrentDomain.UnhandledException += OnDomainUnhandledException;
            TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;

            base.OnStartup(e);
        }

        protected override void OnExit(ExitEventArgs e)
        {
            DispatcherUnhandledException -= OnDispatcherUnhandledException;
            AppDomain.CurrentDomain.UnhandledException -= OnDomainUnhandledException;
            TaskScheduler.UnobservedTaskException -= OnUnobservedTaskException;

            base.OnExit(e);
        }

        private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
        {
            CrashLogger.LogException("DispatcherUnhandledException", e.Exception);
            MessageBox.Show(
                $"Terjadi kesalahan tak terduga pada aplikasi.\n\nDetail teknis disimpan di:\n{CrashLogger.LogFilePath}\n\nDisarankan untuk menutup lalu membuka kembali aplikasi.",
                "Kesalahan Aplikasi",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
            e.Handled = true;
        }

        private void OnDomainUnhandledException(object sender, UnhandledExceptionEventArgs e)
        {
            if (e.ExceptionObject is Exception ex)
            {
                CrashLogger.LogException($"AppDomain.UnhandledException (Terminating={e.IsTerminating})", ex);
            }
            else
            {
                CrashLogger.LogMessage(
                    $"AppDomain.UnhandledException (Terminating={e.IsTerminating})",
                    e.ExceptionObject?.ToString() ?? "Objek kesalahan tidak diketahui.");
            }
        }

        private void OnUnobservedTaskException(object? sender, UnobservedTaskExceptionEventArgs e)
        {
            CrashLogger.LogException("TaskScheduler.UnobservedTaskException", e.Exception);
            e.SetObserved();
        }
    }
}