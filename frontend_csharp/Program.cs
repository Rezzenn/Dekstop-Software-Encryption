using System;
using System.Runtime.InteropServices;

class Program
{
    [DllImport("backend_rust.dll", CallingConvention = CallingConvention.Cdecl)]
    public static extern int tambah(int a, int b);

    static void Main()
    {
        int hasil = tambah(10, 25);
        Console.WriteLine($"Hasil dari Rust: {hasil}");
    }
}