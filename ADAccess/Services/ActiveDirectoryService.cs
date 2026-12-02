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
    private const AuthenticationTypes BindingOptions = AuthenticationTypes.Secure | AuthenticationTypes.Signing | AuthenticationTypes.Sealing;
    private readonly IPasswordChangeApi _passwordApi;

    public ActiveDirectoryService() : this(new WindowsPasswordChangeApi()) { }
    public ActiveDirectoryService(IPasswordChangeApi passwordApi) => _passwordApi = passwordApi;

    public Task<CredentialResult> CheckCredentialsAsync(ConnectionSettings settings, string password) => Task.Run(() =>
    {
        var validation = InputValidator.ValidateCredentials(settings, password);
        if (validation != null) return new CredentialResult(CredentialStatus.Error, "Проверьте введённые данные", validation, "VALIDATION");
        try
        {
            // Construct, bind, query and dispose on the same worker thread (ADSI uses COM).
            using var root = CreateEntry(settings, password, "RootDSE");
            root.RefreshCache(new[] { "defaultNamingContext", "dnsHostName" });
            var namingContext = root.Properties["defaultNamingContext"].Value as string;
            var controller = root.Properties["dnsHostName"].Value as string ?? settings.Target;
            AccountDetails? account = null;
            try
            {
                if (!string.IsNullOrEmpty(namingContext))
                    account = ReadAccount(settings, password, namingContext, controller);
            }
            catch (Exception ex) when (ex is COMException or InvalidOperationException or FormatException or OverflowException or ArgumentException)
            {
                // An optional directory query must never turn an accepted password into a failed login.
                account = new AccountDetails("—", "—", controller, null, null, false,
                    "Вход подтверждён, но дополнительные атрибуты недоступны. Срок действия пароля неизвестен.");
            }
            return new CredentialResult(CredentialStatus.Success, "Учётные данные подтверждены",
                "Контроллер домена принял логин и пароль. Ниже — доступные сведения об учётной записи.", "LDAP bind OK", account);
        }
        catch (DirectoryServicesCOMException ex)
        {
            return DirectoryErrorMapper.FromDirectoryError(ex.ErrorCode, ex.ExtendedErrorMessage);
        }
        catch (COMException ex)
        {
            return DirectoryErrorMapper.FromDirectoryError(ex.ErrorCode, null);
        }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException)
        {
            return new CredentialResult(CredentialStatus.Error, "Не удалось подключиться к каталогу",
                "Проверьте имя домена, контроллер и настройки корпоративной сети.", $"HRESULT 0x{ex.HResult:X8}");
        }
    });

    public Task<PasswordChangeResult> ChangePasswordAsync(ConnectionSettings settings, string currentPassword, string newPassword) => Task.Run(() =>
    {
        var error = InputValidator.ValidateCredentials(settings, currentPassword)
            ?? InputValidator.ValidateNewPassword(currentPassword, newPassword, newPassword);
        if (error != null) return new PasswordChangeResult(false, "Проверьте введённые данные", error, "VALIDATION");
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
            return new NetworkResult(settings.Target, false, "Имя не разрешено", false, false, timer.ElapsedMilliseconds);
        }
        var probes = await Task.WhenAll(ProbePortAsync(settings.Target, 389), ProbePortAsync(settings.Target, 445));
        return new NetworkResult(settings.Target, true, string.Join(", ", addresses.Select(a => a.ToString())), probes[0], probes[1], timer.ElapsedMilliseconds);
    }

    public static string EscapeLdapFilter(string value) => value.Replace("\\", "\\5c").Replace("*", "\\2a")
        .Replace("(", "\\28").Replace(")", "\\29").Replace("\0", "\\00");

    private static DirectoryEntry CreateEntry(ConnectionSettings settings, string password, string suffix, string? host = null) =>
        new($"LDAP://{host ?? settings.Target}/{suffix}", settings.QualifiedUserName, password, BindingOptions);

    private static AccountDetails ReadAccount(ConnectionSettings settings, string password, string namingContext, string controller)
    {
        using var searchRoot = CreateEntry(settings, password, namingContext, controller);
        using var search = new DirectorySearcher(searchRoot)
        {
            Filter = $"(&(objectCategory=person)(objectClass=user)(sAMAccountName={EscapeLdapFilter(settings.UserName)}))",
            SizeLimit = 2,
            ClientTimeout = TimeSpan.FromSeconds(10),
            ServerTimeLimit = TimeSpan.FromSeconds(10),
            ReferralChasing = ReferralChasingOption.None
        };
        search.PropertiesToLoad.AddRange(new[] { "displayName", "userPrincipalName", "pwdLastSet", "msDS-UserPasswordExpiryTimeComputed", "userAccountControl" });
        using var matches = search.FindAll();
        if (matches.Count != 1)
            return new AccountDetails("—", "—", controller, null, null, false, "Вход подтверждён. Дополнительные сведения о пользователе недоступны.");
        var result = matches[0];
        var expiry = GetInteger(result, "msDS-UserPasswordExpiryTimeComputed");
        var flags = GetInteger(result, "userAccountControl") ?? 0;
        var neverExpires = (flags & 0x10000) != 0;
        return new AccountDetails(GetString(result, "displayName"), GetString(result, "userPrincipalName"), controller,
            FromFileTime(GetInteger(result, "pwdLastSet")), FromFileTime(expiry), neverExpires,
            expiry == null ? "Каталог не вернул срок действия пароля." : expiry == long.MaxValue && !neverExpires
                ? "Каталог не вычисляет срок действия пароля для этого типа учётной записи." : expiry == 0 && !neverExpires
                ? "Каталог сообщает требование смены пароля. Если оно установлено только что, повторный вход может потребовать смену." : null);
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
