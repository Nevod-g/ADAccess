using System;
using System.Diagnostics;
using System.DirectoryServices;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using ADAccess.Models;

namespace ADAccess.Services;

public interface IPasswordChangeApi
{
    uint ChangePassword(string domainOrServer, string userName, string currentPassword, string newPassword);
}

public sealed class WindowsPasswordChangeApi : IPasswordChangeApi
{
    public uint ChangePassword(string domainOrServer, string userName, string currentPassword, string newPassword) =>
        NetUserChangePassword(domainOrServer, userName, currentPassword, newPassword);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint NetUserChangePassword(string domainname, string username, string oldpassword, string newpassword);
}

public sealed class ActiveDirectoryService : IDirectoryService
{
    private readonly IPasswordChangeApi _passwordApi;

    public ActiveDirectoryService() : this(new WindowsPasswordChangeApi()) { }
    public ActiveDirectoryService(IPasswordChangeApi passwordApi) => _passwordApi = passwordApi;

    public Task<CredentialResult> CheckCredentialsAsync(ConnectionSettings settings, string password, Action<string>? log = null) => Task.Run(() =>
    {
        var validation = InputValidator.ValidateCredentials(settings, password);
        if (validation != null) return new CredentialResult(CredentialStatus.Error, "Check your input", validation, "VALIDATION");
        try
        {
            // Construct, bind, query and dispose on the same worker thread (ADSI uses COM).
            using var root = new DirectoryEntry($"LDAP://{settings.Target}", settings.UserName, password);
            log?.Invoke($"ADSI bind: {root.Path} ({root.AuthenticationType}) as {settings.UserName}");
            _ = root.NativeObject;
            log?.Invoke("LDAP bind OK");
            var controller = "Unknown";
            AccountDetails account;
            try
            {
                controller = root.Options?.GetCurrentServerName() ?? "Unknown";
                log?.Invoke($"Responding controller: {controller}");
                account = ReadAccount(settings, root, controller, log);
            }
            catch (Exception ex) when (ex is COMException or InvalidOperationException or FormatException or OverflowException or ArgumentException)
            {
                // An optional directory query must never turn an accepted password into a failed login.
                LogDirectoryError(ex, log);
                account = new AccountDetails("—", "—", controller, null, null, false,
                    "Credentials accepted; additional attributes are unavailable. Password expiry is unknown.");
            }
            return new CredentialResult(CredentialStatus.Success, "Credentials accepted",
                "The domain controller accepted the username and password.", "LDAP bind OK", account);
        }
        catch (DirectoryServicesCOMException ex)
        {
            LogDirectoryError(ex, log);
            return DirectoryErrorMapper.FromDirectoryError(ex.ErrorCode, ex.ExtendedErrorMessage);
        }
        catch (COMException ex)
        {
            LogDirectoryError(ex, log);
            return DirectoryErrorMapper.FromDirectoryError(ex.ErrorCode, null);
        }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException)
        {
            return new CredentialResult(CredentialStatus.Error, "Directory connection failed",
                "Check the domain, controller name and network connection.", $"HRESULT 0x{ex.HResult:X8}");
        }
    });

    public Task<PasswordChangeResult> ChangePasswordAsync(ConnectionSettings settings, string currentPassword, string newPassword) => Task.Run(() =>
    {
        var error = InputValidator.ValidateCredentials(settings, currentPassword)
            ?? InputValidator.ValidateNewPassword(currentPassword, newPassword, newPassword);
        if (error != null) return new PasswordChangeResult(false, "Check your input", error, "VALIDATION");
        // Do not LDAP-bind first: an expired/temporary password may be rejected for logon,
        // yet still be valid for this self-service Windows password-change operation.
        var status = _passwordApi.ChangePassword(settings.Target, settings.UserName, currentPassword, newPassword);
        return DirectoryErrorMapper.FromPasswordChangeStatus(status);
    });

    public async Task<NetworkResult> CheckNetworkAsync(ConnectionSettings settings)
    {
        var validation = InputValidator.ValidateTarget(settings);
        if (validation != null) throw new ArgumentException(validation);
        var timer = Stopwatch.StartNew();
        IPAddress[] addresses;
        try
        {
            addresses = await Dns.GetHostAddressesAsync(settings.Target).WaitAsync(TimeSpan.FromSeconds(5));
        }
        catch (Exception ex) when (ex is SocketException or TimeoutException or ArgumentException)
        {
            return new NetworkResult(settings.Target, false, "Name not resolved", false, false, timer.ElapsedMilliseconds);
        }
        var probes = await Task.WhenAll(ProbePortAsync(settings.Target, 389), ProbePortAsync(settings.Target, 445));
        return new NetworkResult(settings.Target, true, string.Join(", ", addresses.Select(a => a.ToString())), probes[0], probes[1], timer.ElapsedMilliseconds);
    }

    public static string EscapeLdapFilter(string value) => value.Replace("\\", "\\5c").Replace("*", "\\2a")
        .Replace("(", "\\28").Replace(")", "\\29").Replace("\0", "\\00");


    private static void LogDirectoryError(Exception ex, Action<string>? log)
    {
        log?.Invoke($"ADSI: {ex.GetType().Name}, HRESULT 0x{ex.HResult:X8}");
        if (ex is COMException) log?.Invoke($"Windows: {ex.Message}");
        if (ex is DirectoryServicesCOMException directory)
        {
            log?.Invoke($"ExtendedError: 0x{directory.ExtendedError:X8}");
            if (!string.IsNullOrEmpty(directory.ExtendedErrorMessage))
                log?.Invoke(directory.ExtendedErrorMessage);
        }
    }

    private static AccountDetails ReadAccount(ConnectionSettings settings, DirectoryEntry searchRoot, string controller, Action<string>? log)
    {
        using var search = new DirectorySearcher(searchRoot)
        {
            Filter = $"(&(objectCategory=person)(objectClass=user)(sAMAccountName={EscapeLdapFilter(settings.UserName)}))",
            SizeLimit = 2,
            ClientTimeout = TimeSpan.FromSeconds(10),
            ServerTimeLimit = TimeSpan.FromSeconds(10),
            ReferralChasing = ReferralChasingOption.None
        };
        search.PropertiesToLoad.AddRange(new[] { "displayName", "userPrincipalName", "pwdLastSet", "msDS-UserPasswordExpiryTimeComputed", "userAccountControl" });
        log?.Invoke($"LDAP search: {searchRoot.Path} {search.Filter}");
        using var matches = search.FindAll();
        log?.Invoke($"LDAP search entries: {matches.Count}");
        if (matches.Count != 1)
            return new AccountDetails("—", "—", controller, null, null, false, "Credentials accepted. Additional account details are unavailable.");
        var result = matches[0];
        if (log != null)
            foreach (var attribute in search.PropertiesToLoad.OfType<string>())
                foreach (var value in result.Properties[attribute])
                    log($"{attribute}={Convert.ToString(value, CultureInfo.InvariantCulture)}");
        var expiry = GetInteger(result, "msDS-UserPasswordExpiryTimeComputed");
        var flags = GetInteger(result, "userAccountControl") ?? 0;
        var neverExpires = (flags & 0x10000) != 0;
        return new AccountDetails(GetString(result, "displayName"), GetString(result, "userPrincipalName"), controller,
            FromFileTime(GetInteger(result, "pwdLastSet")), FromFileTime(expiry), neverExpires,
            expiry == null ? "The directory did not return a password expiry date." : expiry == long.MaxValue && !neverExpires
                ? "The directory does not compute password expiry for this account type." : expiry == 0 && !neverExpires
                ? "The directory requires a password change. A recently applied requirement may take effect at the next sign-in." : null);
    }

    private static string GetString(SearchResult result, string property) =>
        result.Properties[property].Count > 0 ? result.Properties[property][0]?.ToString() ?? "—" : "—";

    private static long? GetInteger(SearchResult result, string property) =>
        result.Properties[property].Count > 0 ? Convert.ToInt64(result.Properties[property][0], CultureInfo.InvariantCulture) : null;

    public static DateTimeOffset? FromFileTime(long? value) =>
        value is > 0 and < 2650467743999999999L ? new DateTimeOffset(DateTime.FromFileTimeUtc(value.Value)) : null;

    private static async Task<bool> ProbePortAsync(string host, int port)
    {
        using var client = new TcpClient();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        try { await client.ConnectAsync(host, port, timeout.Token); return true; }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException) { return false; }
    }
}
