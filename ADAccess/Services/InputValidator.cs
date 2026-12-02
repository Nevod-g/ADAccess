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
            return "Enter a DNS or NetBIOS domain, for example corp.example.com. Omit LDAP:// and the port.";
        if (settings.Server.Length > 0 && !IsHost(settings.Server))
            return "Enter a controller hostname, for example dc01.corp.example.com. Omit the path and port.";
        return null;
    }

    public static string? ValidateCredentials(ConnectionSettings settings, string password)
    {
        var targetError = ValidateTarget(settings);
        if (targetError != null) return targetError;
        if (string.IsNullOrWhiteSpace(settings.UserName)) return "Enter a username.";
        // The password-change API takes sAMAccountName. Never guess it from an email/UPN.
        if (settings.UserName.Length > 256 || settings.UserName.Any(char.IsControl) ||
            settings.UserName.IndexOfAny("\"/\\[]:;|=,+*?<>@".ToCharArray()) >= 0 || settings.UserName.EndsWith('.'))
            return "Use a short AD username (sAMAccountName), for example j.smith. Enter the domain separately; email and DOMAIN\\user are not supported.";
        if (string.IsNullOrEmpty(password)) return "Enter the current or temporary password. Empty passwords are not checked.";
        if (password.Contains('\0')) return "The password contains an invalid null character.";
        return null;
    }

    public static string? ValidateNewPassword(string current, string password, string confirmation)
    {
        if (string.IsNullOrEmpty(password)) return "Enter a new password.";
        if (password.Contains('\0')) return "The password contains an invalid null character.";
        if (!string.Equals(password, confirmation, StringComparison.Ordinal)) return "The new passwords do not match.";
        if (string.Equals(current, password, StringComparison.Ordinal)) return "The new password must differ from the current password.";
        return null;
    }

    private static bool IsHost(string value) =>
        Regex.IsMatch(value, @"\A(?=.{1,253}\z)[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?\z", RegexOptions.CultureInvariant)
        && !value.Contains("..");
}
