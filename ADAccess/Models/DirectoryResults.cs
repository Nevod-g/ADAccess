using System;

namespace ADAccess.Models;

public sealed record ConnectionSettings(string Domain, string UserName, string Server = "")
{
    public string Target => string.IsNullOrWhiteSpace(Server) ? Domain : Server;
    public string QualifiedUserName => $"{Domain}\\{UserName}";
}

public enum CredentialStatus
{
    Success, MustChangePassword, PasswordExpired, InvalidCredentials, UserNotFound,
    LockedOut, Disabled, AccountExpired, LogonRestricted, ServerUnavailable, Error
}

public sealed record AccountDetails(
    string DisplayName, string PrincipalName, string DomainController,
    DateTimeOffset? PasswordLastSet, DateTimeOffset? PasswordExpiresAt,
    bool PasswordNeverExpires, string? Warning = null);

public sealed record CredentialResult(
    CredentialStatus Status, string Title, string Message, string Code,
    AccountDetails? Account = null)
{
    public bool NeedsPasswordChange => Status is CredentialStatus.MustChangePassword or CredentialStatus.PasswordExpired;
    public bool IsSuccess => Status == CredentialStatus.Success;
}

public sealed record PasswordChangeResult(bool Success, string Title, string Message, string Code);

public sealed record NetworkResult(
    string Host, bool DnsResolved, string Addresses, bool LdapReachable,
    bool PasswordServiceReachable, long ElapsedMilliseconds);
