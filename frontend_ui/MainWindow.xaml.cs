using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32;

namespace frontend_ui
{
    public partial class MainWindow : Window
    {
        private const int StatusOk = 0;
        private const int StatusCancelled = 2;
        private const int StatusFileNotFound = 11;
        private const int StatusAccessDenied = 12;
        private const int StatusDiskFull = 13;
        private const int StatusUnsupportedVersion = 21;
        private const int StatusWrongPasswordOrCorrupted = 30;

        private static readonly SolidColorBrush BorderDefaultBrush = CreateFrozenBrush(51, 65, 85);
        private static readonly SolidColorBrush BorderHighlightBrush = CreateFrozenBrush(99, 102, 241);
        private static readonly SolidColorBrush StatusDefaultBrush = CreateFrozenBrush(203, 213, 225);
        private static readonly SolidColorBrush StatusErrorBrush = CreateFrozenBrush(248, 113, 113);
        private static readonly SolidColorBrush StatusSuccessBrush = CreateFrozenBrush(74, 222, 128);

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate void ProgressCallback(byte percent);

        [DllImport("backend_rust.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr vault_session_create();

        [DllImport("backend_rust.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern void vault_session_cancel(IntPtr session);

        [DllImport("backend_rust.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern void vault_session_free(IntPtr session);

        [DllImport("backend_rust.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int vault_encrypt_file(
            IntPtr session,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string inputPath,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string outputPath,
            byte[] password,
            nuint passwordLen,
            ProgressCallback? progressCb,
            out IntPtr errorOut);

        [DllImport("backend_rust.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int vault_decrypt_file(
            IntPtr session,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string inputPath,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string outputPath,
            byte[] password,
            nuint passwordLen,
            ProgressCallback? progressCb,
            out IntPtr errorOut);

        [DllImport("backend_rust.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern void vault_free_string(IntPtr ptr);

        private bool _isProcessing;
        private bool _closeWhenDone;
        private bool _isPasswordVisible;
        private IntPtr _activeSession = IntPtr.Zero;

        public MainWindow()
        {
            InitializeComponent();
        }

        private bool IsEncryptMode() => ModeEncryptRadio.IsChecked == true;

        private static SolidColorBrush CreateFrozenBrush(byte r, byte g, byte b)
        {
            var brush = new SolidColorBrush(Color.FromRgb(r, g, b));
            brush.Freeze();
            return brush;
        }

        private void Mode_Changed(object sender, RoutedEventArgs e)
        {
            if (SourceLabel == null ||
                OutputLabel == null ||
                ActionButton == null ||
                ConfirmPasswordSection == null ||
                SourcePathBox == null ||
                OutputPathBox == null ||
                VaultProgressBar == null ||
                ProgressPercentText == null ||
                StatusText == null ||
                ProgressDetailText == null)
            {
                return;
            }

            if (IsEncryptMode())
            {
                SourceLabel.Text = "File sumber yang akan dikunci";
                OutputLabel.Text = "Lokasi penyimpanan file .vault";
                ActionButton.Content = "Mulai Enkripsi";
                ConfirmPasswordSection.Visibility = Visibility.Visible;
            }
            else
            {
                SourceLabel.Text = "File brankas .vault yang akan dibuka";
                OutputLabel.Text = "Lokasi file hasil dekripsi";
                ActionButton.Content = "Mulai Dekripsi";
                ConfirmPasswordSection.Visibility = Visibility.Collapsed;
                ConfirmPasswordInput.Clear();
                ConfirmPasswordVisibleInput.Clear();
            }

            SourcePathBox.Clear();
            OutputPathBox.Clear();
            ResetProgress("Mode diganti. Pilih file sumber dan tujuan.");
        }

        private void Window_DragOver(object sender, DragEventArgs e)
        {
            if (_isProcessing || !e.Data.GetDataPresent(DataFormats.FileDrop))
            {
                e.Effects = DragDropEffects.None;
                MainCardBorder.BorderBrush = BorderDefaultBrush;
                e.Handled = true;
                return;
            }

            e.Effects = DragDropEffects.Copy;
            MainCardBorder.BorderBrush = BorderHighlightBrush;
            e.Handled = true;
        }

        private void Window_DragLeave(object sender, DragEventArgs e)
        {
            MainCardBorder.BorderBrush = BorderDefaultBrush;
        }

        private void Window_Drop(object sender, DragEventArgs e)
        {
            MainCardBorder.BorderBrush = BorderDefaultBrush;

            if (_isProcessing || !e.Data.GetDataPresent(DataFormats.FileDrop))
            {
                return;
            }

            if (e.Data.GetData(DataFormats.FileDrop) is string[] files && files.Length > 0)
            {
                string dropped = files[0];
                if (!File.Exists(dropped))
                {
                    ShowStatus("Silakan seret file tunggal, bukan folder.", isError: true);
                    return;
                }

                SourcePathBox.Text = dropped;
                OutputPathBox.Text = SuggestOutputPath(dropped, IsEncryptMode());
                ResetProgress("File dipilih lewat seret dan lepas. Isi kata sandi lalu mulai proses.");
            }
        }

        private void BrowseSourceButton_Click(object sender, RoutedEventArgs e)
        {
            var dialog = new OpenFileDialog
            {
                Title = IsEncryptMode() ? "Pilih file yang akan dikunci" : "Pilih file .vault",
                Filter = IsEncryptMode()
                    ? "Semua file (*.*)|*.*"
                    : "File Brankas (*.vault)|*.vault|Semua file (*.*)|*.*"
            };

            if (dialog.ShowDialog() != true)
            {
                return;
            }

            SourcePathBox.Text = dialog.FileName;
            OutputPathBox.Text = SuggestOutputPath(dialog.FileName, IsEncryptMode());
        }

        private void BrowseOutputButton_Click(object sender, RoutedEventArgs e)
        {
            var dialog = new SaveFileDialog
            {
                Title = IsEncryptMode() ? "Simpan file brankas" : "Simpan file hasil dekripsi",
                Filter = IsEncryptMode()
                    ? "File Brankas (*.vault)|*.vault"
                    : "Semua file (*.*)|*.*"
            };

            string suggested = !string.IsNullOrWhiteSpace(OutputPathBox.Text)
                ? OutputPathBox.Text.Trim()
                : (!string.IsNullOrWhiteSpace(SourcePathBox.Text)
                    ? SuggestOutputPath(SourcePathBox.Text.Trim(), IsEncryptMode())
                    : string.Empty);

            if (!string.IsNullOrEmpty(suggested))
            {
                dialog.FileName = Path.GetFileName(suggested);
                string? dir = Path.GetDirectoryName(suggested);
                if (!string.IsNullOrEmpty(dir) && Directory.Exists(dir))
                {
                    dialog.InitialDirectory = dir;
                }
            }

            if (dialog.ShowDialog() == true)
            {
                OutputPathBox.Text = dialog.FileName;
            }
        }

        private void TogglePasswordButton_Click(object sender, RoutedEventArgs e)
        {
            if (!_isPasswordVisible)
            {
                PasswordVisibleInput.Text = PasswordInput.Password;
                ConfirmPasswordVisibleInput.Text = ConfirmPasswordInput.Password;
                PasswordInput.Visibility = Visibility.Collapsed;
                PasswordVisibleInput.Visibility = Visibility.Visible;
                ConfirmPasswordInput.Visibility = Visibility.Collapsed;
                ConfirmPasswordVisibleInput.Visibility = Visibility.Visible;
                TogglePasswordButton.Content = "Sembunyi";
                _isPasswordVisible = true;
            }
            else
            {
                PasswordInput.Password = PasswordVisibleInput.Text;
                ConfirmPasswordInput.Password = ConfirmPasswordVisibleInput.Text;
                PasswordVisibleInput.Clear();
                ConfirmPasswordVisibleInput.Clear();
                PasswordVisibleInput.Visibility = Visibility.Collapsed;
                PasswordInput.Visibility = Visibility.Visible;
                ConfirmPasswordVisibleInput.Visibility = Visibility.Collapsed;
                ConfirmPasswordInput.Visibility = Visibility.Visible;
                TogglePasswordButton.Content = "Lihat";
                _isPasswordVisible = false;
            }
        }

        private async void ActionButton_Click(object sender, RoutedEventArgs e)
        {
            if (_isProcessing)
            {
                return;
            }

            bool encryptMode = IsEncryptMode();
            string inputPath = SourcePathBox.Text.Trim();
            string outputPath = OutputPathBox.Text.Trim();
            string passwordText = _isPasswordVisible ? PasswordVisibleInput.Text : PasswordInput.Password;
            string confirmPasswordText = _isPasswordVisible ? ConfirmPasswordVisibleInput.Text : ConfirmPasswordInput.Password;

            if (string.IsNullOrEmpty(inputPath) || !File.Exists(inputPath))
            {
                ShowStatus("File sumber belum dipilih atau tidak ditemukan.", isError: true);
                return;
            }

            if (string.IsNullOrEmpty(outputPath))
            {
                ShowStatus("Lokasi file tujuan wajib diisi.", isError: true);
                return;
            }

            try
            {
                string fullInput = Path.GetFullPath(inputPath);
                string fullOutput = Path.GetFullPath(outputPath);
                if (string.Equals(fullInput, fullOutput, StringComparison.OrdinalIgnoreCase))
                {
                    ShowStatus("File sumber dan file tujuan tidak boleh sama.", isError: true);
                    return;
                }

                string? outDir = Path.GetDirectoryName(fullOutput);
                if (!string.IsNullOrEmpty(outDir) && !Directory.Exists(outDir))
                {
                    ShowStatus("Folder tujuan tidak ditemukan.", isError: true);
                    return;
                }
            }
            catch (Exception ex)
            {
                ShowStatus($"Lokasi file tidak valid: {ex.Message}", isError: true);
                return;
            }

            if (string.IsNullOrEmpty(passwordText))
            {
                ShowStatus("Kata sandi utama tidak boleh kosong.", isError: true);
                return;
            }

            if (encryptMode && !string.Equals(passwordText, confirmPasswordText, StringComparison.Ordinal))
            {
                ShowStatus("Konfirmasi kata sandi tidak cocok.", isError: true);
                return;
            }

            if (File.Exists(outputPath))
            {
                MessageBoxResult confirm = MessageBox.Show(
                    "File tujuan sudah ada. Apakah Anda yakin ingin menimpanya?",
                    "Konfirmasi Timpa File",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Warning);
                if (confirm != MessageBoxResult.Yes)
                {
                    return;
                }
            }

            long fileSize = 0;
            try
            {
                fileSize = new FileInfo(inputPath).Length;
            }
            catch (Exception ex)
            {
                ShowStatus($"Tidak dapat membaca ukuran file sumber: {ex.Message}", isError: true);
                return;
            }

            IntPtr session;
            try
            {
                session = vault_session_create();
            }
            catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
            {
                ShowStatus(DescribeNativeLoadError(ex), isError: true);
                return;
            }

            if (session == IntPtr.Zero)
            {
                ShowStatus("Gagal membuat sesi operasi di backend Rust.", isError: true);
                return;
            }

            _activeSession = session;
            _closeWhenDone = false;
            SetBusyState(true);
            VaultProgressBar.Value = 0;
            ProgressPercentText.Text = "0%";
            ProgressDetailText.Text = FormatBytes(fileSize);
            ProgressDetailText.Visibility = Visibility.Visible;
            ShowStatus(encryptMode ? "Menyiapkan enkripsi..." : "Menyiapkan dekripsi...", isError: false);

            byte[] passwordBytes = Encoding.UTF8.GetBytes(passwordText);
            var stopwatch = Stopwatch.StartNew();

            (int Code, string Error) result;
            try
            {
                result = await Task.Run(() =>
                {
                    int lastReportedPct = -1;
                    ProgressCallback callback = percent =>
                    {
                        if (percent == lastReportedPct)
                        {
                            return;
                        }
                        lastReportedPct = percent;

                        TimeSpan elapsed = stopwatch.Elapsed;
                        double elapsedSec = Math.Max(elapsed.TotalSeconds, 0.001);
                        double processedBytes = fileSize > 0 ? fileSize * (percent / 100.0) : 0;
                        double speedMbPerSec = (processedBytes / (1024.0 * 1024.0)) / elapsedSec;

                        _ = Dispatcher.InvokeAsync(() =>
                        {
                            if (!_isProcessing)
                            {
                                return;
                            }
                            VaultProgressBar.Value = percent;
                            ProgressPercentText.Text = $"{percent}%";
                            StatusText.Text = encryptMode
                                ? $"Mengenkripsi file... {percent}%"
                                : $"Mendekripsi file... {percent}%";
                            ProgressDetailText.Text = fileSize > 0
                                ? $"{FormatBytes(fileSize)} • {elapsed:mm\\:ss} • {speedMbPerSec:F1} MB/s"
                                : $"{elapsed:mm\\:ss}";
                        }, DispatcherPriority.Background);
                    };

                    IntPtr errorPtr = IntPtr.Zero;
                    try
                    {
                        int code = encryptMode
                            ? vault_encrypt_file(
                                session,
                                inputPath,
                                outputPath,
                                passwordBytes,
                                (nuint)passwordBytes.Length,
                                callback,
                                out errorPtr)
                            : vault_decrypt_file(
                                session,
                                inputPath,
                                outputPath,
                                passwordBytes,
                                (nuint)passwordBytes.Length,
                                callback,
                                out errorPtr);

                        GC.KeepAlive(callback);

                        string errorMessage = code == StatusOk
                            ? string.Empty
                            : ReadAndFreeError(errorPtr);
                        if (code == StatusOk && errorPtr != IntPtr.Zero)
                        {
                            vault_free_string(errorPtr);
                        }

                        return (Code: code, Error: errorMessage);
                    }
                    catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
                    {
                        return (Code: -1, Error: DescribeNativeLoadError(ex));
                    }
                    catch (Exception ex)
                    {
                        return (Code: -1, Error: $"Terjadi kesalahan tak terduga: {ex.Message}");
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(passwordBytes);
                    }
                });
            }
            finally
            {
                stopwatch.Stop();
                _activeSession = IntPtr.Zero;
                SafeFreeSession(session);
                SetBusyState(false);
            }

            if (result.Code == StatusOk)
            {
                VaultProgressBar.Value = 100;
                ProgressPercentText.Text = "100%";
                ProgressDetailText.Text = $"{FormatBytes(fileSize)} • selesai dalam {stopwatch.Elapsed:mm\\:ss\\.f}";
                ProgressDetailText.Visibility = Visibility.Visible;
                ClearPasswordInputs();
                ShowStatus(
                    encryptMode
                        ? $"Berhasil mengunci file ke: {outputPath}"
                        : $"Berhasil membuka file ke: {outputPath}",
                    isSuccess: true);
            }
            else if (result.Code == StatusCancelled)
            {
                VaultProgressBar.Value = 0;
                ProgressPercentText.Text = "0%";
                ProgressDetailText.Text = $"Dibatalkan setelah {stopwatch.Elapsed:mm\\:ss}";
                ProgressDetailText.Visibility = Visibility.Visible;
                ShowStatus("Proses dibatalkan. File sementara telah dibersihkan.", isError: false);
            }
            else
            {
                VaultProgressBar.Value = 0;
                ProgressPercentText.Text = "0%";
                ProgressDetailText.Text = string.Empty;
                ProgressDetailText.Visibility = Visibility.Collapsed;
                ShowStatus(FormatErrorMessage(result.Code, result.Error, encryptMode), isError: true);
            }

            if (_closeWhenDone)
            {
                Close();
            }
        }

        private void CancelButton_Click(object sender, RoutedEventArgs e)
        {
            if (!_isProcessing || _activeSession == IntPtr.Zero)
            {
                return;
            }
            CancelButton.IsEnabled = false;
            ShowStatus("Mengirim permintaan pembatalan ke backend Rust...", isError: false);
            vault_session_cancel(_activeSession);
        }

        protected override void OnClosing(CancelEventArgs e)
        {
            if (_isProcessing)
            {
                e.Cancel = true;
                _closeWhenDone = true;
                CancelButton.IsEnabled = false;
                ShowStatus("Membatalkan proses aktif sebelum menutup jendela...", isError: false);
                if (_activeSession != IntPtr.Zero)
                {
                    vault_session_cancel(_activeSession);
                }
                return;
            }
            base.OnClosing(e);
        }

        private static string SuggestOutputPath(string inputPath, bool encryptMode)
        {
            if (encryptMode)
            {
                return inputPath + ".vault";
            }
            if (inputPath.EndsWith(".vault", StringComparison.OrdinalIgnoreCase) && inputPath.Length > 6)
            {
                return inputPath[..^6];
            }
            return inputPath + ".decoded";
        }

        private static string ReadAndFreeError(IntPtr errorPtr)
        {
            if (errorPtr == IntPtr.Zero)
            {
                return "Terjadi kesalahan yang tidak diketahui.";
            }

            try
            {
                return Marshal.PtrToStringUTF8(errorPtr) ?? "Terjadi kesalahan yang tidak diketahui.";
            }
            finally
            {
                vault_free_string(errorPtr);
            }
        }

        private static void SafeFreeSession(IntPtr session)
        {
            if (session == IntPtr.Zero)
            {
                return;
            }
            try
            {
                vault_session_free(session);
            }
            catch
            {
                // Hindari menyembunyikan hasil utama jika library native gagal dibebaskan.
            }
        }

        private static string DescribeNativeLoadError(Exception ex) => ex switch
        {
            DllNotFoundException => "File backend_rust.dll tidak ditemukan. Jalankan cargo build --release terlebih dahulu.",
            EntryPointNotFoundException => "Versi backend_rust.dll belum sesuai dengan aplikasi. Jalankan cargo build --release terlebih dahulu.",
            BadImageFormatException => "Arsitektur backend_rust.dll tidak cocok dengan frontend_ui (pastikan keduanya x64).",
            _ => ex.Message
        };

        private static string FormatErrorMessage(int code, string rawMessage, bool encryptMode) => code switch
        {
            StatusAccessDenied => $"{rawMessage}\nTip: Pastikan file tidak sedang dipakai aplikasi lain dan folder tujuan tidak diblokir Windows Security.",
            StatusFileNotFound => encryptMode
                ? $"{rawMessage}\nTip: Jika menyimpan ke Dokumen atau OneDrive, Windows Security (Controlled folder access) mungkin memblokir aplikasi. Coba simpan ke folder biasa di luar area itu."
                : $"{rawMessage}\nTip: Pastikan file sumber masih ada dan lokasi tujuan dapat ditulisi.",
            StatusDiskFull => $"{rawMessage}\nTip: Ruang penyimpanan pada drive tujuan penuh.",
            StatusWrongPasswordOrCorrupted => "Kata sandi salah atau file brankas rusak/dimodifikasi.",
            StatusUnsupportedVersion => $"{rawMessage}\nTip: Versi file brankas ini tidak didukung oleh aplikasi.",
            _ => rawMessage
        };

        private static string FormatBytes(long bytes)
        {
            if (bytes < 1024) return $"{bytes} B";
            double kb = bytes / 1024.0;
            if (kb < 1024) return $"{kb:F1} KB";
            double mb = kb / 1024.0;
            if (mb < 1024) return $"{mb:F1} MB";
            double gb = mb / 1024.0;
            return $"{gb:F2} GB";
        }

        private void SetBusyState(bool busy)
        {
            _isProcessing = busy;
            ModeEncryptRadio.IsEnabled = !busy;
            ModeDecryptRadio.IsEnabled = !busy;
            SourcePathBox.IsEnabled = !busy;
            OutputPathBox.IsEnabled = !busy;
            BrowseSourceButton.IsEnabled = !busy;
            BrowseOutputButton.IsEnabled = !busy;
            PasswordInput.IsEnabled = !busy;
            PasswordVisibleInput.IsEnabled = !busy;
            ConfirmPasswordInput.IsEnabled = !busy;
            ConfirmPasswordVisibleInput.IsEnabled = !busy;
            TogglePasswordButton.IsEnabled = !busy;
            ActionButton.IsEnabled = !busy;
            CancelButton.IsEnabled = busy;
        }

        private void ClearPasswordInputs()
        {
            PasswordInput.Clear();
            PasswordVisibleInput.Clear();
            ConfirmPasswordInput.Clear();
            ConfirmPasswordVisibleInput.Clear();
        }

        private void ResetProgress(string message)
        {
            VaultProgressBar.Value = 0;
            ProgressPercentText.Text = "0%";
            ProgressDetailText.Text = string.Empty;
            ProgressDetailText.Visibility = Visibility.Collapsed;
            ShowStatus(message, isError: false);
        }

        private void ShowStatus(string message, bool isError = false, bool isSuccess = false)
        {
            StatusText.Text = message;
            if (isError)
            {
                StatusText.Foreground = StatusErrorBrush;
            }
            else if (isSuccess)
            {
                StatusText.Foreground = StatusSuccessBrush;
            }
            else
            {
                StatusText.Foreground = StatusDefaultBrush;
            }
        }
    }
}