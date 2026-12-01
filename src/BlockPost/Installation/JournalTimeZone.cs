using System.Globalization;

namespace BlockPost.Installation;

public static class JournalTimeZone
{
    public static TimeZoneInfo Resolve(string? value)
    {
        var id = value?.Trim();
        if (!string.IsNullOrEmpty(id))
        {
            if (id[0] is '+' or '-')
            {
                if (id.Length is 2 or 3 && id[1..].All(char.IsAsciiDigit) &&
                    int.TryParse(id, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out int hours) &&
                    hours is >= -14 and <= 14)
                {
                    // Короткое смещение не зависит от базы часовых поясов и сезонных переводов часов.
                    var label = "UTC" + id;
                    return TimeZoneInfo.CreateCustomTimeZone(label, TimeSpan.FromHours(hours), label, label);
                }
            }
            else if (TimeZoneInfo.TryFindSystemTimeZoneById(id, out var zone))
            {
                return zone;
            }
        }

        throw new InvalidDataException("Введите смещение от UTC, например +3, +4 или -5, либо доступный часовой пояс.");
    }
}
