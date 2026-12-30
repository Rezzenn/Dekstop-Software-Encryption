using System;

namespace frontend_ui.Models
{
    public static class VaultStatusCodes
    {
        public const int StatusOk = 0;
        public const int StatusCancelled = 2;
        public const int StatusInvalidInput = 10;
        public const int StatusFileNotFound = 11;
        public const int StatusAccessDenied = 12;
        public const int StatusDiskFull = 13;
        public const int StatusIoError = 14;
        public const int StatusInvalidFormat = 20;
        public const int StatusUnsupportedVersion = 21;
        public const int StatusWrongPasswordOrCorrupted = 30;
        public const int StatusCryptoError = 40;
        public const int StatusInternalPanic = 99;
        public const int StatusNativeError = -1;
    }

    public sealed class VaultResult
    {
        public int StatusCode { get; }
        public string ErrorMessage { get; }
        public TimeSpan Elapsed { get; }

        public bool IsSuccess => StatusCode == VaultStatusCodes.StatusOk;
        public bool IsCancelled => StatusCode == VaultStatusCodes.StatusCancelled;

        private VaultResult(int statusCode, string errorMessage, TimeSpan elapsed)
        {
            StatusCode = statusCode;
            ErrorMessage = errorMessage;
            Elapsed = elapsed;
        }

        public static VaultResult Ok(TimeSpan elapsed) =>
            new(VaultStatusCodes.StatusOk, string.Empty, elapsed);

        public static VaultResult Fail(int statusCode, string errorMessage, TimeSpan elapsed) =>
            new(statusCode, errorMessage, elapsed);
    }
}