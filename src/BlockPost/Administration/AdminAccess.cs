namespace BlockPost.Administration;

/// <summary>Разделяет управление учётными записями и рабочие функции админки.</summary>
public static class AdminAccess
{
    public static bool IsAllowed(string path, bool super)
    {
        if (!HasPrefix(path, "/admin")) return true;
        if (!super) return !HasPrefix(path, "/admin/admins") && !HasPrefix(path, "/admin/learning-control");
        // Разрешённые пути перечислены явно: новый рабочий раздел не попадёт суперадмину автоматически.
        return IsPath(path, "/admin") || IsPath(path, "/admin/logout") ||
            IsPath(path, "/admin/password") || IsPath(path, "/admin/learning-control") ||
            IsPath(path, "/admin/admins") || IsPath(path, "/admin/admins/create") ||
            IsPath(path, "/admin/admins/delete") || IsPath(path, "/admin/admins/reset");
    }

    private static bool IsPath(string path, string expected) =>
        path.Equals(expected, StringComparison.OrdinalIgnoreCase) ||
        path.Equals(expected + "/", StringComparison.OrdinalIgnoreCase);

    private static bool HasPrefix(string path, string expected) =>
        path.Equals(expected, StringComparison.OrdinalIgnoreCase) ||
        path.StartsWith(expected + "/", StringComparison.OrdinalIgnoreCase);
}
