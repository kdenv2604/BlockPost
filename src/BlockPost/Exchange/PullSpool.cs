using System.Buffers;
using System.Buffers.Binary;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace BlockPost.Exchange;

public sealed record PullManifest
{
    public PullManifest(string id, long length, string sha256)
    {
        if (length < 0)
            throw new PullLimitException("Размер объекта выходит за пределы передачи BlockPost.");
        if (!IsLowerHex(id, 32) || !IsLowerHex(sha256, 64))
            throw new InvalidDataException("Некорректный идентификатор объекта или SHA-256.");
        Id = id;
        Length = length;
        Sha256 = sha256;
    }

    public string Id { get; }
    public long Length { get; }
    public string Sha256 { get; }

    [System.Text.Json.Serialization.JsonIgnore]
    public long PartCount => Length / PullSpool.PartBytes + (Length % PullSpool.PartBytes == 0 ? 0 : 1);

    public int GetPartLength(long index)
    {
        if (index < 0 || index >= PartCount)
            throw new ArgumentOutOfRangeException(nameof(index));
        return (int)Math.Min(PullSpool.PartBytes, Length - index * PullSpool.PartBytes);
    }

    private static bool IsLowerHex(string? value, int length) =>
        value?.Length == length && value.All(character => character is >= '0' and <= '9' or >= 'a' and <= 'f');
}

public class PullLimitException(string message, Exception? innerException = null) : IOException(message, innerException);

public sealed class PullQuotaException : PullLimitException
{
    public PullQuotaException(Exception? innerException = null)
        : this("Недостаточно места или исчерпана квота временного хранилища BlockPost.", innerException) { }

    internal PullQuotaException(string message, Exception? innerException) : base(message, innerException) { }
}

/// <summary>Хранит только шифртекст. Ключи живут в памяти, поэтому продолжение возможно в пределах одного процесса.</summary>
public sealed class PullSpool
{
    public const int PartBytes = 256 * 1024;

    private readonly string directory;
    private readonly long? maximumSpoolBytes;
    private readonly object quotaLock = new();
    private long reservedBytes;
    private long pendingBytes;

    public PullSpool(string directory, long? maximumSpoolBytes = null)
    {
        if (maximumSpoolBytes is <= 0)
            throw new ArgumentOutOfRangeException(nameof(maximumSpoolBytes));
        this.directory = Path.GetFullPath(directory);
        this.maximumSpoolBytes = maximumSpoolBytes;
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(this.directory);
        }
        else
        {
            Directory.CreateDirectory(this.directory,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            if ((File.GetUnixFileMode(this.directory) & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0)
                throw new InvalidDataException("Каталог временных файлов BlockPost доступен другим пользователям на запись.");
        }
        if ((File.GetAttributes(this.directory) & FileAttributes.ReparsePoint) != 0)
            throw new InvalidDataException("Каталог временных файлов BlockPost не может быть ссылкой.");
    }

    public async Task<PullSpoolBlob> CaptureAsync(Stream source, long? declaredLength, CancellationToken cancellationToken,
        long? maximumLength = null)
    {
        ArgumentNullException.ThrowIfNull(source);
        if (maximumLength is < 0)
            throw new ArgumentOutOfRangeException(nameof(maximumLength));
        if (declaredLength is < 0 || declaredLength > maximumLength)
            throw new PullLimitException("Размер объекта превышает лимит передачи BlockPost.");
        cancellationToken.ThrowIfCancellationRequested();

        var storage = new Storage(this);
        try
        {
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            byte[] buffer = ArrayPool<byte>.Shared.Rent(PartBytes);
            try
            {
                long length = 0;
                long part = 0;
                long? limit = declaredLength ?? maximumLength;
                while (limit is null || length < limit.Value)
                {
                    int wanted = limit is long bound ? (int)Math.Min(PartBytes, bound - length) : PartBytes;
                    int count = await source.ReadAtLeastAsync(buffer.AsMemory(0, wanted), wanted,
                        false, cancellationToken).ConfigureAwait(false);
                    if (count != 0)
                    {
                        if (count > long.MaxValue - length)
                            throw new PullLimitException("Длина объекта BlockPost не представима.");
                        var payload = buffer.AsMemory(0, count);
                        await storage.WritePartAsync(part++, payload, cancellationToken).ConfigureAwait(false);
                        hash.AppendData(payload.Span);
                        length += count;
                    }
                    if (count < wanted)
                        break;
                }

                if (length == limit &&
                    await source.ReadAsync(buffer.AsMemory(0, 1), cancellationToken).ConfigureAwait(false) != 0)
                {
                    // Читаем только один лишний байт, не вычисляя limit + 1.
                    if (length == maximumLength)
                        throw new PullLimitException("Размер объекта превышает лимит передачи BlockPost.");
                    throw new InvalidDataException("Длина тела больше заявленной.");
                }
                if (declaredLength is long expected && length != expected)
                    throw new InvalidDataException("Длина тела меньше заявленной.");

                var manifest = new PullManifest(Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16)),
                    length, Convert.ToHexStringLower(hash.GetCurrentHash()));
                return new PullSpoolBlob(storage, manifest);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
            }
        }
        catch
        {
            storage.Dispose();
            throw;
        }
    }

    public PullSpoolReceiver BeginReceive(PullManifest manifest)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        return new PullSpoolReceiver(new Storage(this), manifest);
    }

    private void ReserveWrite(int bytes)
    {
        lock (quotaLock)
        {
            if (bytes > (maximumSpoolBytes ?? long.MaxValue) - reservedBytes)
                throw new PullQuotaException();
            long available = GetAvailableBytes();
            // Уже записанные данные учитывает файловая система. Вычитаем ещё
            // обещанные записи, которые параллельные передачи не успели закончить.
            if (available < pendingBytes || bytes > available - pendingBytes)
                throw new PullQuotaException();
            reservedBytes += bytes;
            pendingBytes += bytes;
        }
    }

    private void FinishWrite(int bytes, bool retainsReservation)
    {
        lock (quotaLock)
        {
            pendingBytes -= bytes;
            if (!retainsReservation)
                reservedBytes -= bytes;
        }
    }

    private void Release(long bytes)
    {
        lock (quotaLock)
            reservedBytes -= bytes;
    }

    private long GetAvailableBytes()
    {
        try
        {
            // На Unix DriveInfo передаёт сам каталог в statvfs. Windows DriveInfo
            // сводит путь к диску, поэтому спрашиваем Win32 API о точном каталоге.
            if (!OperatingSystem.IsWindows())
                return new DriveInfo(directory).AvailableFreeSpace;
            string path = Path.EndsInDirectorySeparator(directory) ? directory : directory + Path.DirectorySeparatorChar;
            if (!GetDiskFreeSpaceEx(path, out ulong available, out _, out _))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            return (long)Math.Min(available, (ulong)long.MaxValue);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or Win32Exception or OverflowException)
        {
            throw new PullQuotaException("Не удалось проверить свободное место временного хранилища BlockPost.", error);
        }
    }

    private static bool IsStorageCapacityError(Exception error)
    {
        if (error is not IOException)
            return false;
        int code = error.HResult & 0xffff;
        return OperatingSystem.IsWindows()
            ? code is 39 or 112 or 223 or 1295 // HANDLE_DISK_FULL, DISK_FULL, FILE_TOO_LARGE, DISK_QUOTA_EXCEEDED
            // EFBIG и ENOSPC совпадают. Значение EDQUOT различается у BSD и Linux.
            : code is 27 or 28 || code == (OperatingSystem.IsFreeBSD() || OperatingSystem.IsMacOS() ? 69 : 122);
    }

    [DllImport("kernel32.dll", EntryPoint = "GetDiskFreeSpaceExW", CharSet = CharSet.Unicode, ExactSpelling = true,
        SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetDiskFreeSpaceEx(string directory, out ulong available, out ulong total, out ulong free);

    internal sealed class Storage : IDisposable
    {
        private const int NonceBytes = 12;
        private const int TagBytes = 16;
        private const int OverheadBytes = NonceBytes + TagBytes;

        private readonly PullSpool spool;
        private readonly FileStream file;
        private readonly byte[] key;
        private long committedBytes;
        private long reserved;
        private bool writeFailed;
        private bool disposed;

        public Storage(PullSpool spool)
        {
            this.spool = spool;
            var options = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.ReadWrite,
                Share = FileShare.None,
                Options = FileOptions.Asynchronous | FileOptions.RandomAccess | FileOptions.DeleteOnClose
            };
            if (!OperatingSystem.IsWindows())
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            string path = Path.Combine(spool.directory, $"pull-{Guid.NewGuid():N}.tmp");
            key = RandomNumberGenerator.GetBytes(32);
            try
            {
                file = new FileStream(path, options);
            }
            catch (Exception error)
            {
                CryptographicOperations.ZeroMemory(key);
                if (IsStorageCapacityError(error))
                    throw new PullQuotaException(error);
                throw;
            }
        }

        public async Task WritePartAsync(long index, ReadOnlyMemory<byte> plaintext, CancellationToken cancellationToken)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (writeFailed)
                throw new IOException("Временный файл BlockPost нельзя продолжить после ошибки записи.");
            int length = plaintext.Length + OverheadBytes;
            if (committedBytes > long.MaxValue - length)
                throw new PullQuotaException();
            byte[] record = ArrayPool<byte>.Shared.Rent(length);
            try
            {
                Encrypt(index, plaintext.Span, record.AsSpan(0, length));
                cancellationToken.ThrowIfCancellationRequested();
                spool.ReserveWrite(length);
                reserved += length;
                bool retainsReservation = true;
                try
                {
                    await RandomAccess.WriteAsync(file.SafeFileHandle, record.AsMemory(0, length), committedBytes,
                        cancellationToken).ConfigureAwait(false);
                    committedBytes += length;
                }
                catch (Exception error)
                {
                    // Отмена записи может оставить часть шифртекста. Убираем её до повторной
                    // попытки. Новый nonce нужен и при повторной записи того же номера части.
                    try
                    {
                        RandomAccess.SetLength(file.SafeFileHandle, committedBytes);
                    }
                    catch (Exception rollbackError)
                    {
                        writeFailed = true;
                        if (IsStorageCapacityError(error) || IsStorageCapacityError(rollbackError))
                            throw new PullQuotaException(new AggregateException(error, rollbackError));
                        throw;
                    }
                    reserved -= length;
                    retainsReservation = false;
                    if (IsStorageCapacityError(error))
                        throw new PullQuotaException(error);
                    throw;
                }
                finally
                {
                    spool.FinishWrite(length, retainsReservation);
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(record);
            }
        }

        public async Task<byte[]> ReadPartAsync(long index, int payloadLength, CancellationToken cancellationToken)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            int length = payloadLength + OverheadBytes;
            long lastOffset = committedBytes - length;
            if (index < 0 || lastOffset < 0 || index > lastOffset / (PartBytes + OverheadBytes))
                throw new EndOfStreamException("Часть временного файла BlockPost прочитана не полностью.");
            long offset = index * (PartBytes + OverheadBytes);
            byte[] record = ArrayPool<byte>.Shared.Rent(length);
            try
            {
                int read = 0;
                while (read < length)
                {
                    int count = await RandomAccess.ReadAsync(file.SafeFileHandle, record.AsMemory(read, length - read),
                        offset + read, cancellationToken).ConfigureAwait(false);
                    if (count == 0)
                        throw new EndOfStreamException("Часть временного файла BlockPost прочитана не полностью.");
                    read += count;
                }
                return Decrypt(index, record.AsSpan(0, length));
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(record);
            }
        }

        public void Dispose()
        {
            if (disposed)
                return;
            disposed = true;
            CryptographicOperations.ZeroMemory(key);
            try
            {
                file.Dispose();
            }
            finally
            {
                spool.Release(reserved);
            }
        }

        private void Encrypt(long index, ReadOnlySpan<byte> plaintext, Span<byte> record)
        {
            Span<byte> nonce = record[..NonceBytes];
            RandomNumberGenerator.Fill(nonce);
            Span<byte> associatedData = stackalloc byte[12];
            WriteAssociatedData(associatedData, index, plaintext.Length);
            using var aes = new AesGcm(key, TagBytes);
            aes.Encrypt(nonce, plaintext, record[OverheadBytes..], record.Slice(NonceBytes, TagBytes), associatedData);
        }

        private byte[] Decrypt(long index, ReadOnlySpan<byte> record)
        {
            byte[] plaintext = GC.AllocateUninitializedArray<byte>(record.Length - OverheadBytes);
            Span<byte> associatedData = stackalloc byte[12];
            WriteAssociatedData(associatedData, index, plaintext.Length);
            try
            {
                using var aes = new AesGcm(key, TagBytes);
                aes.Decrypt(record[..NonceBytes], record[OverheadBytes..], record.Slice(NonceBytes, TagBytes),
                    plaintext, associatedData);
                return plaintext;
            }
            catch
            {
                CryptographicOperations.ZeroMemory(plaintext);
                throw;
            }
        }

        private static void WriteAssociatedData(Span<byte> destination, long index, int length)
        {
            // Тег связывает шифртекст с местом и длиной части внутри объекта.
            BinaryPrimitives.WriteInt64BigEndian(destination, index);
            BinaryPrimitives.WriteInt32BigEndian(destination[8..], length);
        }
    }
}

/// <summary>Владеет временным объектом. Части читаются без загрузки объекта целиком.</summary>
public sealed class PullSpoolBlob : IDisposable
{
    private PullSpool.Storage? storage;

    internal PullSpoolBlob(PullSpool.Storage storage, PullManifest manifest)
    {
        this.storage = storage;
        Manifest = manifest;
    }

    public PullManifest Manifest { get; }
    public long Length => Manifest.Length;

    public Task<byte[]> ReadPartAsync(long index, CancellationToken cancellationToken)
    {
        var current = storage ?? throw new ObjectDisposedException(nameof(PullSpoolBlob));
        return current.ReadPartAsync(index, Manifest.GetPartLength(index), cancellationToken);
    }

    /// <summary>Поток заимствует объект. Объект должен оставаться открытым до закрытия потока.</summary>
    public Stream OpenRead()
    {
        ObjectDisposedException.ThrowIf(storage is null, this);
        return new BlobReadStream(this);
    }

    public void Dispose() => Interlocked.Exchange(ref storage, null)?.Dispose();

    private sealed class BlobReadStream(PullSpoolBlob blob) : Stream
    {
        private byte[]? part;
        private long nextPart;
        private int offset;
        private long position;
        private bool disposed;

        public override bool CanRead => !disposed;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => blob.Length;
        public override long Position
        {
            get => position;
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count) =>
            ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            cancellationToken.ThrowIfCancellationRequested();
            if (buffer.IsEmpty || position == blob.Length)
                return 0;

            part ??= await blob.ReadPartAsync(nextPart, cancellationToken).ConfigureAwait(false);
            int count = Math.Min(buffer.Length, part.Length - offset);
            part.AsMemory(offset, count).CopyTo(buffer);
            offset += count;
            position += count;
            if (offset == part.Length)
            {
                CryptographicOperations.ZeroMemory(part);
                part = null;
                offset = 0;
                nextPart++;
            }
            return count;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && part is not null)
            {
                CryptographicOperations.ZeroMemory(part);
                part = null;
            }
            disposed = true;
            base.Dispose(disposing);
        }

        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}

/// <summary>Хранит принятые части до завершения. Вызовы для одного объекта выполняются последовательно.</summary>
public sealed class PullSpoolReceiver : IDisposable
{
    private readonly PullManifest manifest;
    private readonly IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
    private PullSpool.Storage? storage;
    private bool disposed;

    internal PullSpoolReceiver(PullSpool.Storage storage, PullManifest manifest)
    {
        this.storage = storage;
        this.manifest = manifest;
    }

    public long NextPart { get; private set; }

    /// <summary>Массив должен оставаться неизменным до завершения вызова.</summary>
    public async Task AppendAsync(byte[] data, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(data);
        var current = storage ?? throw new ObjectDisposedException(nameof(PullSpoolReceiver));
        if (NextPart >= manifest.PartCount || data.Length != manifest.GetPartLength(NextPart))
            throw new InvalidDataException("Длина части не совпадает с описанием объекта.");
        await current.WritePartAsync(NextPart, data, cancellationToken).ConfigureAwait(false);
        hash.AppendData(data);
        NextPart++;
    }

    public PullSpoolBlob Complete()
    {
        var current = storage ?? throw new ObjectDisposedException(nameof(PullSpoolReceiver));
        if (NextPart != manifest.PartCount || !CryptographicOperations.FixedTimeEquals(hash.GetCurrentHash(),
                Convert.FromHexString(manifest.Sha256)))
            throw new InvalidDataException("Полученный объект не совпадает с описанием по длине или SHA-256.");
        var blob = new PullSpoolBlob(current, manifest);
        storage = null;
        Dispose();
        return blob;
    }

    public void Dispose()
    {
        if (disposed)
            return;
        disposed = true;
        hash.Dispose();
        Interlocked.Exchange(ref storage, null)?.Dispose();
    }
}
