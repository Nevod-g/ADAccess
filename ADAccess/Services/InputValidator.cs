using System;
using System.Linq;
using System.Text.RegularExpressions;
using ADAccess.Models;

namespace ADAccess.Services;

public static class InputValidator
{
    public static string? ValidateTarget(ConnectionSettings settings)
    {
        if (!IsHost(settings.Domain))
            return "Укажите DNS- или NetBIOS-имя домена, например corp.example.com. Без LDAP:// и номера порта.";
        if (settings.Server.Length > 0 && !IsHost(settings.Server))
            return "Контроллер указывается именем узла, например dc01.corp.example.com. Без пути и номера порта.";
        return null;
    }

    public static string? ValidateCredentials(ConnectionSettings settings, string password)
    {
        var targetError = ValidateTarget(settings);
        if (targetError != null) return targetError;
        if (string.IsNullOrWhiteSpace(settings.UserName)) return "Введите имя пользователя.";
        // The password-change API takes sAMAccountName. Never guess it from an email/UPN.
        if (settings.UserName.Length > 256 || settings.UserName.Any(char.IsControl) ||
            settings.UserName.IndexOfAny("\"/\\[]:;|=,+*?<>@".ToCharArray()) >= 0 || settings.UserName.EndsWith('.'))
            return "Введите короткое имя AD (sAMAccountName), например ivan.petrov. Домен задаётся отдельно; email и DOMAIN\\user не подходят.";
        if (string.IsNullOrEmpty(password)) return "Введите текущий или временный пароль. Пустой пароль не проверяется.";
        if (password.Contains('\0')) return "Пароль содержит недопустимый нулевой символ.";
        return null;
    }

    public static string? ValidateNewPassword(string current, string password, string confirmation)
    {
        if (string.IsNullOrEmpty(password)) return "Введите новый пароль.";
        if (password.Contains('\0')) return "Пароль содержит недопустимый нулевой символ.";
        if (!string.Equals(password, confirmation, StringComparison.Ordinal)) return "Новый пароль и подтверждение не совпадают.";
        if (string.Equals(current, password, StringComparison.Ordinal)) return "Новый пароль должен отличаться от текущего.";
        return null;
    }

    private static bool IsHost(string value) =>
        Regex.IsMatch(value, @"\A(?=.{1,253}\z)[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?\z", RegexOptions.CultureInvariant)
        && !value.Contains("..");
}
