using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using frontend_ui.Models;

namespace frontend_ui.Services
{
    public sealed class VaultNativeService
    {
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

        private readonly object _sessionLock = new();
        private IntPtr _activeSession = IntPtr.Zero;

        public Task<VaultResult> EncryptFileAsync(
            string inputPath,
            string outputPath,
            string password,
            Action<byte, TimeSpan>? onProgress = null) =>
            RunOperationAsync(encryptMode: true, inputPath, outputPath, password, onProgress);

        public Task<VaultResult> DecryptFileAsync(
            string inputPath,
            string outputPath,
            string password,
            Action<byte, TimeSpan>? onProgress = null) =>
            RunOperationAsync(encryptMode: false, inputPath, outputPath, password, onProgress);

        public void CancelActiveSession()
        {
            lock (_sessionLock)
            {
                if (_activeSession != IntPtr.Zero)
                {
                    vault_session_cancel(_activeSession);
                }
            }
        }

        private Task<VaultResult> RunOperationAsync(
            bool encryptMode,
            string inputPath,
            string outputPath,
            string password,
            Action<byte, TimeSpan>? onProgress)
        {
            IntPtr session;
            lock (_sessionLock)
            {
                if (_activeSession != IntPtr.Zero)
                {
                    return Task.FromResult(VaultResult.Fail(
                        VaultStatusCodes.StatusNativeError,
                        "Masih ada proses lain yang sedang berjalan.",
                        TimeSpan.Zero));
                }

                try
                {
                    session = vault_session_create();
                }
                catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
                {
                    return Task.FromResult(VaultResult.Fail(
                        VaultStatusCodes.StatusNativeError,
                        DescribeNativeLoadError(ex),
                        TimeSpan.Zero));
                }

                if (session == IntPtr.Zero)
                {
                    return Task.FromResult(VaultResult.Fail(
                        VaultStatusCodes.StatusNativeError,
                        "Gagal membuat sesi operasi di backend Rust.",
                        TimeSpan.Zero));
                }

                _activeSession = session;
            }

            byte[] passwordBytes = Encoding.UTF8.GetBytes(password);
            var stopwatch = Stopwatch.StartNew();

            return Task.Run(() =>
            {
                try
                {
                    int lastReportedPct = -1;
                    ProgressCallback callback = percent =>
                    {
                        if (percent == lastReportedPct)
                        {
                            return;
                        }
                        lastReportedPct = percent;
                        onProgress?.Invoke(percent, stopwatch.Elapsed);
                    };

                    IntPtr errorPtr = IntPtr.Zero;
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

                    stopwatch.Stop();

                    if (code == VaultStatusCodes.StatusOk)
                    {
                        if (errorPtr != IntPtr.Zero)
                        {
                            vault_free_string(errorPtr);
                        }
                        return VaultResult.Ok(stopwatch.Elapsed);
                    }

                    string errorMessage = ReadAndFreeError(errorPtr);
                    return VaultResult.Fail(code, errorMessage, stopwatch.Elapsed);
                }
                catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
                {
                    stopwatch.Stop();
                    return VaultResult.Fail(
                        VaultStatusCodes.StatusNativeError,
                        DescribeNativeLoadError(ex),
                        stopwatch.Elapsed);
                }
                catch (Exception ex)
                {
                    stopwatch.Stop();
                    CrashLogger.LogException(
                        encryptMode ? "VaultNativeService.Encrypt" : "VaultNativeService.Decrypt",
                        ex);
                    return VaultResult.Fail(
                        VaultStatusCodes.StatusNativeError,
                        $"Terjadi kesalahan tak terduga: {ex.Message}",
                        stopwatch.Elapsed);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(passwordBytes);
                    ReleaseSession(session);
                }
            });
        }

        private void ReleaseSession(IntPtr session)
        {
            lock (_sessionLock)
            {
                if (_activeSession == session)
                {
                    _activeSession = IntPtr.Zero;
                }
                SafeFreeSession(session);
            }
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
            catch (Exception ex)
            {
                CrashLogger.LogException("VaultNativeService.SafeFreeSession", ex);
            }
        }

        private static string DescribeNativeLoadError(Exception ex) => ex switch
        {
            DllNotFoundException => "File backend_rust.dll tidak ditemukan. Jalankan cargo build --release terlebih dahulu.",
            EntryPointNotFoundException => "Versi backend_rust.dll belum sesuai dengan aplikasi. Jalankan cargo build --release terlebih dahulu.",
            BadImageFormatException => "Arsitektur backend_rust.dll tidak cocok dengan frontend_ui.",
            _ => ex.Message
        };
    }
}