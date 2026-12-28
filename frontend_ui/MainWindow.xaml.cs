using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Media;
using Microsoft.Win32;

namespace frontend_ui
{
    public partial class MainWindow : Window
    {
        private const int StatusOk = 0;
        private const int StatusCancelled = 2;

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate void ProgressCallback(byte percent);

        [DllImport("backend_rust.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern void vault_cancel();

        [DllImport("backend_rust.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int vault_encrypt_file(
            [MarshalAs(UnmanagedType.LPUTF8Str)] string inputPath,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string outputPath,
            byte[] password,
            nuint passwordLen,
            ProgressCallback? progressCb,
            out IntPtr errorOut);

        [DllImport("backend_rust.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern int vault_decrypt_file(
            [MarshalAs(UnmanagedType.LPUTF8Str)] string inputPath,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string outputPath,
            byte[] password,
            nuint passwordLen,
            ProgressCallback? progressCb,
            out IntPtr errorOut);

        [DllImport("backend_rust.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern void vault_free_string(IntPtr ptr);

        private bool _isProcessing;
        private bool _isPasswordVisible;

        public MainWindow()
        {
            InitializeComponent();
        }

        private bool IsEncryptMode() => ModeEncryptRadio.IsChecked == true;

        private void Mode_Changed(object sender, RoutedEventArgs e)
        {
            if (SourceLabel == null || OutputLabel == null || ActionButton == null)
            {
                return;
            }

            if (IsEncryptMode())
            {
                SourceLabel.Text = "File sumber yang akan dikunci";
                OutputLabel.Text = "Lokasi penyimpanan file .vault";
                ActionButton.Content = "Mulai Enkripsi";
            }
            else
            {
                SourceLabel.Text = "File brankas .vault yang akan dibuka";
                OutputLabel.Text = "Lokasi file hasil dekripsi";
                ActionButton.Content = "Mulai Dekripsi";
            }

            SourcePathBox.Clear();
            OutputPathBox.Clear();
            ResetProgress("Mode diganti. Pilih file sumber dan tujuan.");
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
                PasswordInput.Visibility = Visibility.Collapsed;
                PasswordVisibleInput.Visibility = Visibility.Visible;
                TogglePasswordButton.Content = "Sembunyi";
                _isPasswordVisible = true;
            }
            else
            {
                PasswordInput.Password = PasswordVisibleInput.Text;
                PasswordVisibleInput.Visibility = Visibility.Collapsed;
                PasswordInput.Visibility = Visibility.Visible;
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

            SetBusyState(true);
            VaultProgressBar.Value = 0;
            ProgressPercentText.Text = "0%";
            ShowStatus(encryptMode ? "Menyiapkan enkripsi..." : "Menyiapkan dekripsi...", isError: false);

            byte[] passwordBytes = Encoding.UTF8.GetBytes(passwordText);

            var result = await Task.Run(() =>
            {
                ProgressCallback callback = percent =>
                {
                    Dispatcher.BeginInvoke(() =>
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
                    });
                };

                IntPtr errorPtr = IntPtr.Zero;
                try
                {
                    int code = encryptMode
                        ? vault_encrypt_file(
                            inputPath,
                            outputPath,
                            passwordBytes,
                            (nuint)passwordBytes.Length,
                            callback,
                            out errorPtr)
                        : vault_decrypt_file(
                            inputPath,
                            outputPath,
                            passwordBytes,
                            (nuint)passwordBytes.Length,
                            callback,
                            out errorPtr);

                    GC.KeepAlive(callback);

                    string errorMessage = ReadAndFreeError(errorPtr);
                    return (Code: code, Error: errorMessage);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(passwordBytes);
                }
            });

            SetBusyState(false);

            if (result.Code == StatusOk)
            {
                VaultProgressBar.Value = 100;
                ProgressPercentText.Text = "100%";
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
                ShowStatus("Proses dibatalkan. File sementara telah dibersihkan.", isError: false);
            }
            else
            {
                VaultProgressBar.Value = 0;
                ProgressPercentText.Text = "0%";
                ShowStatus(result.Error, isError: true);
            }
        }

        private void CancelButton_Click(object sender, RoutedEventArgs e)
        {
            if (!_isProcessing)
            {
                return;
            }
            CancelButton.IsEnabled = false;
            ShowStatus("Mengirim permintaan pembatalan ke backend Rust...", isError: false);
            vault_cancel();
        }

        protected override void OnClosing(CancelEventArgs e)
        {
            if (_isProcessing)
            {
                e.Cancel = true;
                CancelButton.IsEnabled = false;
                ShowStatus("Membatalkan proses aktif sebelum menutup jendela...", isError: false);
                vault_cancel();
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
            TogglePasswordButton.IsEnabled = !busy;
            ActionButton.IsEnabled = !busy;
            CancelButton.IsEnabled = busy;
        }

        private void ClearPasswordInputs()
        {
            PasswordInput.Clear();
            PasswordVisibleInput.Clear();
        }

        private void ResetProgress(string message)
        {
            VaultProgressBar.Value = 0;
            ProgressPercentText.Text = "0%";
            ShowStatus(message, isError: false);
        }

        private void ShowStatus(string message, bool isError = false, bool isSuccess = false)
        {
            StatusText.Text = message;
            if (isError)
            {
                StatusText.Foreground = new SolidColorBrush(Color.FromRgb(248, 113, 113));
            }
            else if (isSuccess)
            {
                StatusText.Foreground = new SolidColorBrush(Color.FromRgb(74, 222, 128));
            }
            else
            {
                StatusText.Foreground = new SolidColorBrush(Color.FromRgb(203, 213, 225));
            }
        }
    }
}