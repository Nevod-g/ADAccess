using System.Globalization;
using System.Text.RegularExpressions;
using ADAccess.Models;

namespace ADAccess.Services;

public static class DirectoryErrorMapper
{
    public static CredentialResult FromDirectoryError(int hresult, string? diagnostic)
    {
        var match = Regex.Match(diagnostic ?? "", @"\bdata\s+([0-9a-f]+)(?=[,\s]|$)",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        var hasSubcode = match.Success && int.TryParse(match.Groups[1].Value,
            NumberStyles.HexNumber, CultureInfo.InvariantCulture, out _);
        var code = hasSubcode ? int.Parse(match.Groups[1].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture) : hresult & 0xffff;
        var reference = hasSubcode ? $"AD data {code:x} · HRESULT 0x{hresult:X8}" : $"HRESULT 0x{hresult:X8}";
        var (status, title, message) = code switch
        {
            1907 => (CredentialStatus.MustChangePassword, "Password change required",
                "Your account requires a new password before sign-in. Replace the current or temporary password below."),
            1330 => (CredentialStatus.PasswordExpired, "Password expired",
                "This password can no longer be used to sign in. Use it to choose a new password below."),
            1326 or 86 => (CredentialStatus.InvalidCredentials, "Credentials not accepted",
                "Check the domain, short username and keyboard layout. No automatic retry will be made."),
            1317 or 2221 => (CredentialStatus.UserNotFound, "User not found",
                "Check the short username and selected domain."),
            1909 => (CredentialStatus.LockedOut, "Account locked",
                "Contact support or wait for the domain lockout period to end. Avoid further sign-in attempts."),
            1331 => (CredentialStatus.Disabled, "Account disabled",
                "Contact your domain administrator to restore access."),
            1793 => (CredentialStatus.AccountExpired, "Account expired",
                "Changing the password will not extend this account's expiry date. Contact your administrator."),
            1327 or 1328 or 1329 or 1385 => (CredentialStatus.LogonRestricted, "Sign-in restricted",
                "Domain policy may restrict the sign-in time, workstation or authentication method. Contact support."),
            53 or 64 or 121 or 1231 or 1355 or 1460 or 1722 or 1727 or 8250 =>
                (CredentialStatus.ServerUnavailable, "Domain controller unavailable",
                "Check your network or VPN, DNS and controller name. Use the Network tab for diagnostics."),
            _ => (CredentialStatus.Error, "Check could not be completed",
                "The directory did not provide a specific reason. Copy the report and share its error code with support.")
        };
        return new CredentialResult(status, title, message, reference);
    }

    public static PasswordChangeResult FromPasswordChangeStatus(uint code)
    {
        var (success, title, message) = code switch
        {
            0 => (true, "Password changed", "Use your new password at the next sign-in. Run a new check manually if needed."),
            86 or 1326 => (false, "Current password not accepted", "Check the current or temporary password above. No automatic retry will be made."),
            1324 or 1325 or 2244 or 2245 or 2246 => (false, "Password rejected by domain policy",
                "Check length, complexity, history and minimum password age. Choose another password or contact support."),
            5 => (false, "Password change not allowed", "This account may lack the right to change its password, or domain policy may block the operation."),
            1909 => (false, "Account locked", "Contact support to unlock the account before changing its password."),
            1331 => (false, "Account disabled", "Contact support to restore access."),
            1317 or 2221 => (false, "User not found", "Check the domain and short username (sAMAccountName)."),
            53 or 64 or 121 or 1231 or 1355 or 1460 or 1722 or 1727 or 2103 or 2453 =>
                (false, "Password service unavailable", "Check VPN and controller access over SMB/RPC. LDAP connectivity alone is not sufficient."),
            _ => (false, "Password change not confirmed",
                "Share the error code with support. If the connection was interrupted, confirm the password's state before retrying.")
        };
        return new PasswordChangeResult(success, title, message, $"NET_API_STATUS {code}");
    }
}
