using System;
using System.Globalization;
using System.Text;
using ADAccess.Models;

namespace ADAccess.Services;

public static class DiagnosticReport
{
    // Passwords are deliberately not accepted by any report-building method.
    public static string ForCredentials(ConnectionSettings settings, CredentialResult result)
    {
        var report = Header(settings, "Credential check");
        report.AppendLine($"Result: {result.Title}").AppendLine(result.Message).AppendLine($"Code: {result.Code}");
        if (result.Account is { } account)
        {
            report.AppendLine($"User: {account.DisplayName}")
                .AppendLine($"UPN: {account.PrincipalName}").AppendLine($"Controller: {account.DomainController}")
                .AppendLine($"Password set: {FormatDate(account.PasswordLastSet)}")
                .AppendLine($"Password expiry: {(account.PasswordNeverExpires ? "Never expires" : FormatDate(account.PasswordExpiresAt))}");
            if (account.Warning != null) report.AppendLine(account.Warning);
        }
        return report.ToString();
    }

    public static string ForPasswordChange(ConnectionSettings settings, PasswordChangeResult result) =>
        Header(settings, "Password change").AppendLine($"Result: {result.Title}")
            .AppendLine(result.Message).AppendLine($"Code: {result.Code}").ToString();

    public static string ForNetwork(ConnectionSettings settings, NetworkResult result) =>
        Header(settings, "Network diagnostics").AppendLine($"Host: {result.Host}")
            .AppendLine($"DNS: {(result.DnsResolved ? "Resolved" : "Not resolved")}; {result.Addresses}")
            .AppendLine($"TCP 389: {Reachability(result.LdapReachable)}")
            .AppendLine($"TCP 445: {Reachability(result.PasswordServiceReachable)}")
            .AppendLine($"Elapsed: {result.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture)} ms").ToString();

    private static StringBuilder Header(ConnectionSettings settings, string operation) => new StringBuilder()
        .AppendLine("AD Access · diagnostic report").AppendLine($"Timestamp: {DateTimeOffset.Now:O}")
        .AppendLine($"Operation: {operation}").AppendLine($"Domain: {settings.Domain}")
        .AppendLine($"Username: {settings.UserName}")
        .AppendLine($"Target: {settings.Target}")
        .AppendLine("No passwords are included.").AppendLine();

    private static string FormatDate(DateTimeOffset? value) =>
        value?.ToLocalTime().ToString("MMM d, yyyy HH:mm", CultureInfo.GetCultureInfo("en-US")) ?? "Unknown";
    private static string Reachability(bool available) => available ? "Reachable" : "Unavailable";
}
