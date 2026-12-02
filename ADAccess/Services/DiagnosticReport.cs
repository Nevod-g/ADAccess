using System;
using System.Text;
using ADAccess.Models;

namespace ADAccess.Services;

public static class DiagnosticReport
{
    // Passwords are deliberately not accepted by any report-building method.
    public static string ForCredentials(ConnectionSettings settings, CredentialResult result)
    {
        var report = Header(settings, "Проверка учётных данных");
        report.AppendLine($"Результат: {result.Title}").AppendLine(result.Message).AppendLine($"Код: {result.Code}");
        if (result.Account is { } account)
        {
            report.AppendLine($"Пользователь: {account.DisplayName}")
                .AppendLine($"UPN: {account.PrincipalName}").AppendLine($"Контроллер: {account.DomainController}")
                .AppendLine($"Пароль изменён: {account.PasswordLastSet?.ToLocalTime().ToString("g") ?? "неизвестно"}")
                .AppendLine($"Срок пароля: {(account.PasswordNeverExpires ? "не ограничен" : account.PasswordExpiresAt?.ToLocalTime().ToString("g") ?? "неизвестно")}");
            if (account.Warning != null) report.AppendLine(account.Warning);
        }
        return report.ToString();
    }

    public static string ForPasswordChange(ConnectionSettings settings, PasswordChangeResult result) =>
        Header(settings, "Смена пароля").AppendLine($"Результат: {result.Title}")
            .AppendLine(result.Message).AppendLine($"Код: {result.Code}").ToString();

    public static string ForNetwork(ConnectionSettings settings, NetworkResult result) =>
        Header(settings, "Диагностика сети").AppendLine($"Узел: {result.Host}")
            .AppendLine($"DNS: {result.DnsResolved}; {result.Addresses}")
            .AppendLine($"TCP 389: {result.LdapReachable}").AppendLine($"TCP 445: {result.PasswordServiceReachable}")
            .AppendLine($"Время: {result.ElapsedMilliseconds} мс").ToString();

    private static StringBuilder Header(ConnectionSettings settings, string operation) => new StringBuilder()
        .AppendLine("AD Access · диагностический отчёт").AppendLine($"Время: {DateTimeOffset.Now:O}")
        .AppendLine($"Операция: {operation}").AppendLine($"Домен: {settings.Domain}")
        .AppendLine($"Логин: {settings.UserName}").AppendLine($"Целевой узел: {settings.Target}")
        .AppendLine("Пароли в отчёт не включаются.").AppendLine();
}
