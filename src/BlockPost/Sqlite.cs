// Copyright 2026 the RU-SAR contributors.
// SPDX-License-Identifier: Apache-2.0
// Adapted from the RuSar.TpmExchange SQLite bindings for BlockPost's
// library resolver and I/O error handling.
// Original Sqlite.cs SHA-256: 7D36CE55AA23D2B8F2A691974EE50A9B58D084A05CADE40129AEC0A0CB2AE9A8

using System.Runtime.InteropServices;

namespace BlockPost;

internal sealed class SqliteException(int code) : IOException($"SQLite error {code}")
{
    public bool IsBusy => (code & 255) is 5 or 6;
}

internal sealed class Sqlite : IDisposable
{
    private const int Row = 100, Done = 101;
    private const int ReadWrite = 0x2, Create = 0x4, FullMutex = 0x10000, NoFollow = 0x01000000;
    private readonly nint _database;

    private Sqlite(nint database) => _database = database;

    public static void Initialize(string path)
    {
        if (!Path.IsPathFullyQualified(path))
            throw new ArgumentException("SQLite requires an absolute native library path.");
        nint library = NativeLibrary.Load(path);
        NativeLibrary.SetDllImportResolver(typeof(Sqlite).Assembly,
            (name, _, _) => name == Native.LibraryName ? library : 0);
        if (Native.sqlite3_libversion_number() < 3054001 || Native.sqlite3_threadsafe() == 0)
            throw new InvalidOperationException("SQLite 3.54.1+ with mutex support is required.");
    }

    public static Sqlite Open(string path, bool create)
    {
        var result = Native.sqlite3_open_v2(path, out nint database,
            ReadWrite | FullMutex | NoFollow | (create ? Create : 0), 0);
        if (result != 0)
        {
            if (database != 0)
                Native.sqlite3_close_v2(database);
            Check(result);
        }
        var connection = new Sqlite(database);
        try
        {
            Check(Native.sqlite3_busy_timeout(database, 1500));
            connection.Exec("PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL;");
            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    public void Exec(string sql) => Check(Native.sqlite3_exec(_database, sql, 0, 0, 0));

    public Statement Prepare(string sql)
    {
        Check(Native.sqlite3_prepare_v2(_database, sql, -1, out nint statement, 0));
        return new Statement(statement);
    }

    public int Changes => Native.sqlite3_changes(_database);

    public void Dispose() => Native.sqlite3_close_v2(_database);

    private static void Check(int result)
    {
        if (result != 0)
            throw new SqliteException(result);
    }

    internal sealed class Statement(nint handle) : IDisposable
    {
        // SQLITE_TRANSIENT требует от SQLite скопировать переданную строку до возврата.
        public void Bind(int index, string value) => Check(Native.sqlite3_bind_text(handle, index, value, -1, -1));
        public void Bind(int index, long value) => Check(Native.sqlite3_bind_int64(handle, index, value));
        public long Integer(int index) => Native.sqlite3_column_int64(handle, index);

        public string Text(int index)
        {
            nint text = Native.sqlite3_column_text(handle, index);
            if (text == 0)
                throw new InvalidDataException("Expected a SQLite text column.");
            return Marshal.PtrToStringUTF8(text, Native.sqlite3_column_bytes(handle, index))!;
        }

        public bool Next()
        {
            int result = Native.sqlite3_step(handle);
            if (result is not (Row or Done))
                Check(result);
            return result == Row;
        }

        public void Execute()
        {
            if (Next())
                throw new InvalidDataException("Unexpected SQLite result row.");
        }

        public void Dispose() => Native.sqlite3_finalize(handle);
    }

    private static class Native
    {
        public const string LibraryName = "blockpost-sqlite-native";

        [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int sqlite3_libversion_number();
        [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int sqlite3_threadsafe();
        [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int sqlite3_open_v2([MarshalAs(UnmanagedType.LPUTF8Str)] string path,
            out nint database, int flags, nint vfs);
        [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int sqlite3_close_v2(nint database);
        [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int sqlite3_busy_timeout(nint database, int milliseconds);
        [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int sqlite3_exec(nint database, [MarshalAs(UnmanagedType.LPUTF8Str)] string sql,
            nint callback, nint context, nint errorMessage);
        [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int sqlite3_prepare_v2(nint database, [MarshalAs(UnmanagedType.LPUTF8Str)] string sql,
            int length, out nint statement, nint tail);
        [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int sqlite3_bind_text(nint statement, int index,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string value, int length, nint destructor);
        [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int sqlite3_bind_int64(nint statement, int index, long value);
        [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int sqlite3_step(nint statement);
        [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl)]
        public static extern long sqlite3_column_int64(nint statement, int index);
        [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl)]
        public static extern nint sqlite3_column_text(nint statement, int index);
        [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int sqlite3_column_bytes(nint statement, int index);
        [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int sqlite3_finalize(nint statement);
        [DllImport(LibraryName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int sqlite3_changes(nint database);
    }
}
