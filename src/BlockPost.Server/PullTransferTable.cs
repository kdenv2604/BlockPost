using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Threading;

/// <summary>Ограниченный реестр передач; срок продлевается только подтверждённым действием через Lease.Touch.</summary>
internal sealed class PullTransferTable<T> : IDisposable where T : class, IDisposable
{
    private readonly object gate = new();
    private readonly Dictionary<string, Entry> entries = new(StringComparer.Ordinal);
    private readonly HashSet<T> ownedValues = new(ReferenceEqualityComparer.Instance);
    private readonly TransferLimits limits;
    private readonly TimeSpan lifetime;
    private readonly Timer timer;
    private bool disposed;

    internal PullTransferTable(TransferLimits limits, TimeSpan lifetime)
    {
        ArgumentNullException.ThrowIfNull(limits);
        if (lifetime <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(lifetime));
        this.limits = limits;
        this.lifetime = lifetime;
        timer = new Timer(static state => ((PullTransferTable<T>)state!).Sweep(), this,
            Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
    }

    /// <summary>
    /// Возвращает существующую передачу либо создаёт её при наличии места.
    /// Фабрика создаёт только лёгкое состояние: без потокового I/O и повторного входа в этот реестр.
    /// </summary>
    internal Lease? TryOpen(string id, Func<T>? create = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(id);
        while (true)
        {
            List<Entry> cleanup;
            lock (gate)
            {
                ObjectDisposedException.ThrowIf(disposed, this);
                long now = Stopwatch.GetTimestamp();
                cleanup = RetireExpired(now);
                if (cleanup.Count == 0)
                {
                    if (entries.TryGetValue(id, out var current))
                    {
                        current.Users++;
                        return new Lease(this, current);
                    }
                    // Повторы и следующие части уже принятой передачи используют
                    // её слот, даже если администратор снизил лимит.
                    if (create is null || limits.TryAcquireInbound() is not { } slot)
                        return null;
                    try
                    {
                        T value = create() ?? throw new InvalidOperationException("Фабрика вернула пустую передачу.");
                        if (!ownedValues.Add(value))
                            throw new InvalidOperationException("Объект уже принадлежит другой передаче.");
                        var entry = new Entry(id, value, slot, Stopwatch.GetTimestamp()) { Users = 1 };
                        entries.Add(id, entry);
                        ScheduleSweep(Stopwatch.GetTimestamp());
                        return new Lease(this, entry);
                    }
                    catch
                    {
                        slot.Dispose();
                        throw;
                    }
                }
            }
            // Освобождаем истёкшие записи до повторной проверки capacity. Удаление
            // файлов не блокирует работу остальных передач и создание их lease.
            DisposeEntries(cleanup);
        }
    }

    internal bool Remove(string id, T expected)
    {
        ArgumentException.ThrowIfNullOrEmpty(id);
        ArgumentNullException.ThrowIfNull(expected);
        Entry? cleanup;
        lock (gate)
        {
            if (disposed || !entries.TryGetValue(id, out var entry) || !ReferenceEquals(entry.Value, expected))
                return false;
            cleanup = Retire(entry);
            ScheduleSweep(Stopwatch.GetTimestamp());
        }
        if (cleanup is not null)
            DisposeEntries([cleanup]);
        return true;
    }

    public void Dispose()
    {
        List<Entry> cleanup = [];
        lock (gate)
        {
            if (disposed)
                return;
            disposed = true;
            foreach (var entry in new List<Entry>(entries.Values))
                if (Retire(entry) is { } ready)
                    cleanup.Add(ready);
        }
        timer.Dispose();
        // Активные lease не прерываем: последняя Release освободит их объекты.
        DisposeEntries(cleanup);
    }

    private bool Touch(Entry entry)
    {
        lock (gate)
        {
            if (disposed || entry.Retired)
                return false;
            long now = Stopwatch.GetTimestamp();
            if (Expired(entry, now))
            {
                // Lease ещё удерживает объект; подтверждение после TTL не может
                // воскресить передачу или продлить уже закончившийся допуск.
                Retire(entry);
                ScheduleSweep(now);
                return false;
            }
            entry.LastConfirmed = now;
            ScheduleSweep(now);
            return true;
        }
    }

    private void Release(Entry entry)
    {
        bool cleanup;
        lock (gate)
        {
            entry.Users--;
            cleanup = entry.Retired && entry.Users == 0;
        }
        if (cleanup)
            DisposeEntries([entry]);
    }

    private void Sweep()
    {
        List<Entry> cleanup;
        lock (gate)
        {
            if (disposed)
                return;
            cleanup = RetireExpired(Stopwatch.GetTimestamp());
        }
        try { DisposeEntries(cleanup); }
        catch (AggregateException error)
        {
            // Исключение пользовательского IDisposable не должно завершать процесс
            // из callback таймера. Остальные объекты уже получили свою попытку cleanup.
            Trace.TraceError("Не удалось освободить истёкшие передачи: {0} ошибок.", error.InnerExceptions.Count);
        }
    }

    // Методы изменения индекса вызываются только под gate. Сами T под ним не освобождаются.
    private List<Entry> RetireExpired(long now)
    {
        List<Entry> cleanup = [];
        foreach (var entry in new List<Entry>(entries.Values))
            if (Expired(entry, now) && Retire(entry) is { } ready)
                cleanup.Add(ready);
        ScheduleSweep(now);
        return cleanup;
    }

    private Entry? Retire(Entry entry)
    {
        entries.Remove(entry.Id);
        entry.Retired = true;
        return entry.Users == 0 ? entry : null;
    }

    private bool Expired(Entry entry, long now) => Stopwatch.GetElapsedTime(entry.LastConfirmed, now) >= lifetime;

    private void ScheduleSweep(long now)
    {
        if (disposed)
            return;
        if (entries.Count == 0)
        {
            timer.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
            return;
        }
        TimeSpan remaining = lifetime;
        foreach (var entry in entries.Values)
        {
            TimeSpan candidate = lifetime - Stopwatch.GetElapsedTime(entry.LastConfirmed, now);
            if (candidate < remaining)
                remaining = candidate;
        }
        // Timer имеет миллисекундную точность и ограниченный максимальный срок.
        // Часы монотонные; при большом TTL очередной callback только перевзведёт таймер.
        double milliseconds = Math.Clamp(Math.Ceiling(remaining.TotalMilliseconds), 1, uint.MaxValue - 1d);
        timer.Change(TimeSpan.FromMilliseconds(milliseconds), Timeout.InfiniteTimeSpan);
    }

    private void DisposeEntries(List<Entry> cleanup)
    {
        List<Exception>? errors = null;
        foreach (var entry in cleanup)
        {
            try { entry.Value.Dispose(); }
            catch (Exception error) { (errors ??= []).Add(error); }
            finally
            {
                // Пока сессия удерживается запросом или удаляет временные файлы,
                // она по-прежнему занимает общий слот.
                lock (gate)
                {
                    ownedValues.Remove(entry.Value);
                    entry.Slot.Dispose();
                }
            }
        }
        if (errors is not null)
            throw new AggregateException("Ошибка освобождения передач.", errors);
    }

    internal sealed class Entry(string id, T value, TransferLimits.Slot slot, long lastConfirmed)
    {
        internal readonly string Id = id;
        internal readonly T Value = value;
        internal readonly TransferLimits.Slot Slot = slot;
        internal long LastConfirmed = lastConfirmed;
        internal int Users;
        internal bool Retired;
    }

    internal sealed class Lease : IDisposable
    {
        private PullTransferTable<T>? owner;
        private readonly Entry entry;

        internal Lease(PullTransferTable<T> owner, Entry entry)
        {
            this.owner = owner;
            this.entry = entry;
        }

        internal T Value => Volatile.Read(ref owner) is not null
            ? entry.Value : throw new ObjectDisposedException(nameof(Lease));

        /// <summary>Вызывать только после проверки подписи/AEAD и владельца; истёкшую передачу не возобновляет.</summary>
        internal bool Touch() => Volatile.Read(ref owner)?.Touch(entry) ?? false;

        public void Dispose() => Interlocked.Exchange(ref owner, null)?.Release(entry);
    }
}
