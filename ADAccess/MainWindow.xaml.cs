using System;
using System.ComponentModel;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using ADAccess.Models;
using ADAccess.Services;

namespace ADAccess;

public partial class MainWindow : Window
{
    private static readonly CultureInfo DisplayCulture = CultureInfo.GetCultureInfo("en-US");
    private readonly IDirectoryService _service;
    private readonly string? _checkLogPath;
    private readonly string? _changeLogPath;
    private string? _logPath;
    private readonly string? _historyPath;
    private readonly string? _domainHistoryPath;
    private readonly string? _controllerHistoryPath;
    private readonly Dictionary<string, List<string>> _controllers = new(StringComparer.OrdinalIgnoreCase);
    private string _controllerDomain = "";
    private bool _logFileAvailable;
    private readonly string _detectedDomain;
    private bool _ready;
    private bool _busy;
    private string _report = "";

    public MainWindow() : this(new ActiveDirectoryService(), Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ADAccess", "Logs", "check-access.log"),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ADAccess", "accounts.jsonl"),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ADAccess", "Logs", "change-password.log"),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ADAccess", "domains.txt"),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ADAccess", "controllers.tsv")) { }

    public MainWindow(IDirectoryService service, string? logPath = null, string? historyPath = null, string? changeLogPath = null, string? domainHistoryPath = null, string? controllerHistoryPath = null)
    {
        _service = service ?? throw new ArgumentNullException(nameof(service));
        _logPath = logPath;
        _checkLogPath = logPath;
        _changeLogPath = changeLogPath;
        _historyPath = historyPath;
        _domainHistoryPath = domainHistoryPath;
        _controllerHistoryPath = controllerHistoryPath;
        InitializeComponent();
        var dnsDomain = "";
        try { dnsDomain = IPGlobalProperties.GetIPGlobalProperties().DomainName; }
        catch (NetworkInformationException) { }
        DomainName.Text = DomainSuggestion.Choose(Environment.UserDomainName, Environment.MachineName, dnsDomain);
        _detectedDomain = DomainName.Text;
        UpdateDomainHint();
        LoadAccountHistory();
        LoadDomainHistory();
        LoadControllerHistory();
        SetControllerDomain(DomainName.Text);
        UserName.Text = Environment.UserName;
        RememberUserName();
        _ready = true;
        UpdateCapsLock();
    }

    private ConnectionSettings GetSettings() => new(DomainName.Text.Trim(), UserName.Text.Trim(), ServerName.Text.Trim());

    private async void CheckButton_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        RememberUserName();
        var settings = GetSettings();
        var password = CurrentPassword.Password;
        StartLog("Check Access", _checkLogPath);
        var error = InputValidator.ValidateCredentials(settings, password);
        if (error != null) { AppendLog(error); ShowValidation(error); return; }
        RememberCheckedDomain(settings.Domain);
        ClearAccount();
        await RunOperationAsync("Checking credentials...", async () =>
        {
            var result = await _service.CheckCredentialsAsync(settings, password,
                line => Dispatcher.Invoke(() => AppendLog(line.Replace(password, "[redacted]", StringComparison.Ordinal))));
            AppendLog($"{result.Title} ({result.Code})");
            SetStatus(result.Title, result.Message, result.Code,
                result.IsSuccess ? "success" : result.NeedsPasswordChange ? "warning" : "error");
            if (result.Account != null) ShowAccount(result.Account);
            if (result.IsSuccess && result.Account != null)
                RememberController(settings.Domain, result.Account.DomainController);
            _report = DiagnosticReport.ForCredentials(settings, result);
        }, logFailure: true);
    }

    private async void ChangePasswordButton_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        RememberUserName();
        var settings = GetSettings();
        var current = CurrentPassword.Password;
        var password = NewPassword.Password;
        StartLog("Change Password", _changeLogPath);
        var error = InputValidator.ValidateCredentials(settings, current)
            ?? InputValidator.ValidateNewPassword(current, password, ConfirmPassword.Password);
        if (error != null) { AppendLog(error); ShowValidation(error); return; }
        await RunOperationAsync("Changing password. Waiting for the controller...", async () =>
        {
            AppendLog($"NetUserChangePassword: target={settings.Target}, username={settings.UserName}");
            var result = await _service.ChangePasswordAsync(settings, current, password);
            AppendLog($"{result.Code}: {result.Title}. {result.Message}");
            ClearAccount();
            SetStatus(result.Title, result.Message, result.Code, result.Success ? "success" : "warning");
            _report = DiagnosticReport.ForPasswordChange(settings, result);
            NewPassword.Clear();
            ConfirmPassword.Clear();
            if (result.Success)
            {
                RevealPassword.IsChecked = false;
                CurrentPassword.Clear();
                ShowSection("check");
            }
        }, logFailure: true);
    }

    private async void NetworkButton_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        var settings = GetSettings();
        var error = InputValidator.ValidateTarget(settings);
        if (error != null) { ShowValidation(error); return; }
        await RunOperationAsync("Checking DNS and network services...", async () =>
        {
            var result = await _service.CheckNetworkAsync(settings);
            NetworkHost.Text = result.Host;
            NetworkDns.Text = result.DnsResolved ? result.Addresses : "Name could not be resolved";
            NetworkLdap.Text = result.LdapReachable ? "Reachable" : "Unavailable or timed out";
            NetworkSmb.Text = result.PasswordServiceReachable ? "Reachable" : "Unavailable or timed out";
            var healthy = result.DnsResolved && result.LdapReachable && result.PasswordServiceReachable;
            SetStatus(healthy ? "Network services reachable" : "Connection needs attention",
                healthy ? "DNS, LDAP and SMB are reachable. No credentials were sent."
                    : "Check your network or VPN, DNS and controller name. See the results below.",
                $"{result.ElapsedMilliseconds} ms · {result.Host}", healthy ? "success" : "warning");
            _report = DiagnosticReport.ForNetwork(settings, result);
        });
    }

    private async Task RunOperationAsync(string activity, Func<Task> operation, bool logFailure = false)
    {
        _report = "";
        SetBusy(true);
        ActivityText.Text = activity;
        try
        {
            await operation();
            ActivityText.Text = $"Completed at {DateTime.Now:HH:mm:ss} · no automatic retries";
        }
        catch (Exception ex)
        {
            // Native exception messages are not shown or exported because they may contain secrets.
            var result = new CredentialResult(CredentialStatus.Error, "Operation not completed",
                "No result was received. If you were changing a password, confirm its state before trying again.",
                $"HRESULT 0x{ex.HResult:X8}");
            SetStatus(result.Title, result.Message, result.Code, "error");
            if (logFailure) AppendLog($"{result.Title}: {ex.GetType().Name} ({result.Code})");
            _report = DiagnosticReport.ForCredentials(GetSettings(), result);
            ActivityText.Text = "Operation ended with an error";
        }
        finally { SetBusy(false); }
    }

    private void SetBusy(bool value)
    {
        _busy = value;
        ConnectionForm.IsEnabled = !value;
        NavigationPanel.IsEnabled = !value;
        PasswordChangeForm.IsEnabled = !value;
        AccountPanel.IsEnabled = !value;
        NetworkButton.IsEnabled = !value;
        ClearButton.IsEnabled = !value;
        CopyReportButton.IsEnabled = !value && _report.Length > 0;
        BusyProgress.Visibility = value ? Visibility.Visible : Visibility.Hidden;
    }

    private void SetStatus(string title, string message, string code, string tone)
    {
        var (background, border, foreground) = tone switch
        {
            "success" => ("#EDF7F0", "#CEE6D6", "#286447"),
            "warning" => ("#FFF7E7", "#EEDAB4", "#8B601B"),
            "error" => ("#FFF1F1", "#EECFCF", "#A13E43"),
            _ => ("#EDF2FC", "#D7E2F7", "#31548D")
        };
        StatusCard.Background = Brush(background);
        StatusCard.BorderBrush = Brush(border);
        StatusTitle.Foreground = Brush(foreground);
        StatusTitle.Text = title;
        StatusMessage.Text = message;
        StatusCode.Text = code;
        StatusCode.Visibility = code.Length == 0 || tone == "success" ? Visibility.Collapsed : Visibility.Visible;
    }

    private void ShowAccount(AccountDetails account)
    {
        AccountIntroText.Visibility = Visibility.Collapsed;
        AccountDetailsGrid.Visibility = Visibility.Visible;
        AccountDisplayName.Text = account.DisplayName;
        AccountPrincipalName.Text = account.PrincipalName;
        AccountController.Text = account.DomainController;
        AccountLastSet.Text = FormatDate(account.PasswordLastSet);
        AccountExpiry.Text = account.PasswordNeverExpires ? "Never expires" : FormatDate(account.PasswordExpiresAt);
        var warning = account.Warning;
        if (!account.PasswordNeverExpires && account.PasswordExpiresAt is { } expiry)
        {
            var days = (expiry - DateTimeOffset.Now).TotalDays;
            warning = days <= 0 ? "The directory reports this password as expired. Change it before your next sign-in."
                : days <= 7 ? $"Password expires in less than {Math.Ceiling(days):0} days. Consider changing it now."
                : warning;
        }
        AccountWarning.Text = warning ?? "";
        AccountWarning.Visibility = warning == null ? Visibility.Collapsed : Visibility.Visible;
    }

    private void ClearAccount()
    {
        AccountIntroText.Visibility = Visibility.Visible;
        AccountDetailsGrid.Visibility = Visibility.Collapsed;
        AccountDisplayName.Text = AccountPrincipalName.Text = AccountController.Text =
            AccountLastSet.Text = AccountExpiry.Text = "—";
        AccountWarning.Text = "";
        AccountWarning.Visibility = Visibility.Collapsed;
    }

    private void ShowSection(string section)
    {
        AccountPanel.Visibility = section == "check" ? Visibility.Visible : Visibility.Collapsed;
        PasswordChangePanel.Visibility = section == "change" ? Visibility.Visible : Visibility.Collapsed;
        NetworkPanel.Visibility = section == "network" ? Visibility.Visible : Visibility.Collapsed;
        LogPanel.Visibility = section == "log" ? Visibility.Visible : Visibility.Collapsed;
        LogNavigation.IsChecked = section == "log";
        CheckNavigation.IsChecked = section == "check";
        ChangeNavigation.IsChecked = section == "change";
        NetworkNavigation.IsChecked = section == "network";
    }

    private void CheckNavigation_Click(object sender, RoutedEventArgs e) { if (!_busy) ShowSection("check"); }
    private void ChangeNavigation_Click(object sender, RoutedEventArgs e) { if (!_busy) ShowSection("change"); }
    private void NetworkNavigation_Click(object sender, RoutedEventArgs e) { if (!_busy) ShowSection("network"); }
    private void LogNavigation_Click(object sender, RoutedEventArgs e) => ShowSection("log");
    private void ClearLog_Click(object sender, RoutedEventArgs e) => ResetOperationLog();

    private void StartLog(string operation, string? path)
    {
        _logPath = path;
        ResetOperationLog();
        AppendLog($"{operation} started.");
        AppendLog($"Build {typeof(MainWindow).Module.ModuleVersionId}; .NET {Environment.Version}; Windows {Environment.OSVersion.Version}; workstation {Environment.MachineName}");
    }

    private void ResetOperationLog()
    {
        CheckLog.Clear();
        _logFileAvailable = _logPath != null;
        if (!_logFileAvailable) return;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_logPath!)!);
            File.WriteAllText(_logPath!, "");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ReportLogFileError(ex);
        }
    }

    private void ReportLogFileError(Exception ex)
    {
        _logFileAvailable = false;
        CheckLog.AppendText($"Could not write {_logPath} ({ex.GetType().Name}).{Environment.NewLine}");
    }

    private void AppendLog(string message)
    {
        var line = $"[{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss.fff zzz}] {message}{Environment.NewLine}";
        CheckLog.AppendText(line);
        if (_logFileAvailable)
        {
            try { File.AppendAllText(_logPath!, line); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { ReportLogFileError(ex); }
        }
        CheckLog.ScrollToEnd();
    }

    private void ShowValidation(string message)
    {
        SetStatus("Check your input", message, "", "warning");
        _report = "";
        CopyReportButton.IsEnabled = false;
    }

    private void HostName_Loaded(object sender, RoutedEventArgs e)
    {
        var field = (ComboBox)sender;
        if (field.Template.FindName("PART_EditableTextBox", field) is TextBox input)
            input.MaxLength = 253;
    }

    private void SetControllerDomain(string domain)
    {
        domain = domain.Trim();
        if (string.Equals(_controllerDomain, domain, StringComparison.OrdinalIgnoreCase)) return;
        _controllerDomain = domain;
        ServerName.Text = "";
        ServerName.Items.Clear();
        if (_controllers.TryGetValue(domain, out var controllers))
            foreach (var controller in controllers) ServerName.Items.Add(controller);
    }

    private bool AddController(string domain, string controller)
    {
        if (controller.Length == 0 || controller.Equals("Unknown", StringComparison.OrdinalIgnoreCase) ||
            InputValidator.ValidateTarget(new ConnectionSettings(domain, "", controller)) != null) return false;
        if (!_controllers.TryGetValue(domain, out var controllers)) _controllers[domain] = controllers = new();
        if (controllers.Contains(controller, StringComparer.OrdinalIgnoreCase)) return false;
        controllers.Insert(0, controller);
        return true;
    }

    private void RememberController(string domain, string controller)
    {
        controller = controller.Trim();
        if (!AddController(domain, controller)) return;
        if (string.Equals(domain, _controllerDomain, StringComparison.OrdinalIgnoreCase))
            ServerName.Items.Insert(0, controller);
        if (_controllerHistoryPath == null) return;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_controllerHistoryPath)!);
            File.AppendAllText(_controllerHistoryPath, $"{domain}\t{controller}{Environment.NewLine}");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            AppendLog("Could not save domain controller history.");
        }
    }

    private void LoadControllerHistory()
    {
        if (_controllerHistoryPath == null || !File.Exists(_controllerHistoryPath)) return;
        try
        {
            foreach (var line in File.ReadLines(_controllerHistoryPath))
                if (line.Split('\t') is [var domain, var controller]) AddController(domain, controller);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ActivityText.Text = "Could not read domain controller history.";
        }
    }

    private bool AddDomain(string domain)
    {
        if (domain.Length == 0 || DomainName.Items.Cast<string>().Contains(domain, StringComparer.OrdinalIgnoreCase))
            return false;
        DomainName.Items.Insert(0, domain);
        return true;
    }

    private void LoadDomainHistory()
    {
        if (_domainHistoryPath == null || !File.Exists(_domainHistoryPath)) return;
        try
        {
            foreach (var domain in File.ReadLines(_domainHistoryPath)) AddDomain(domain.Trim());
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ActivityText.Text = "Could not read domain history.";
        }
    }

    private void RememberCheckedDomain(string domain)
    {
        if (!AddDomain(domain) || _domainHistoryPath == null) return;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_domainHistoryPath)!);
            File.AppendAllText(_domainHistoryPath, domain + Environment.NewLine);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            AppendLog("Could not save domain history.");
        }
    }

    private void UserName_Loaded(object sender, RoutedEventArgs e)
    {
        if (UserName.Template.FindName("PART_EditableTextBox", UserName) is TextBox input)
            input.MaxLength = 256;
    }

    private void UserName_LostKeyboardFocus(object sender, KeyboardFocusChangedEventArgs e)
    {
        if (!UserName.IsKeyboardFocusWithin) RememberUserName();
    }

    private void UserName_DropDownOpened(object? sender, EventArgs e) => RememberUserName();

    private void RememberUserName()
    {
        var entry = new AccountHistoryEntry(DomainName.Text.Trim(), UserName.Text.Trim());
        if (!AddHistoryEntry(entry) || _historyPath == null) return;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_historyPath)!);
            File.AppendAllText(_historyPath, JsonSerializer.Serialize(entry) + Environment.NewLine);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ActivityText.Text = "Could not save account history.";
        }
    }

    private bool AddHistoryEntry(AccountHistoryEntry entry)
    {
        if (string.IsNullOrWhiteSpace(entry.Domain) || string.IsNullOrWhiteSpace(entry.Username)) return false;
        if (UserName.Items.Cast<AccountHistoryEntry>().Any(previous =>
            string.Equals(previous.Domain, entry.Domain, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(previous.Username, entry.Username, StringComparison.OrdinalIgnoreCase))) return false;
        UserName.Items.Insert(0, entry);
        return true;
    }

    private void LoadAccountHistory()
    {
        if (_historyPath == null || !File.Exists(_historyPath)) return;
        try
        {
            foreach (var line in File.ReadLines(_historyPath))
            {
                try
                {
                    if (JsonSerializer.Deserialize<AccountHistoryEntry>(line) is { } entry) AddHistoryEntry(entry);
                }
                catch (JsonException) { continue; }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ActivityText.Text = "Could not read account history.";
        }
    }

    private void UserName_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_ready && UserName.SelectedItem is AccountHistoryEntry entry)
            DomainName.Text = entry.Domain;
    }

    private void Identity_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (!_ready || _busy) return;
        if (sender == DomainName && e.OriginalSource is TextBox editor) SetControllerDomain(editor.Text);
        ClearAccount();
        ResetResult();
        UpdateDomainHint();
        NetworkHost.Text = "—";
        NetworkDns.Text = NetworkLdap.Text = NetworkSmb.Text = "Not checked";
    }

    private void UpdateDomainHint() => DomainName.ToolTip =
        _detectedDomain.Length > 0 && string.Equals(DomainName.Text, _detectedDomain, StringComparison.OrdinalIgnoreCase)
            ? "Detected from this PC; verify before use. Enter a DNS or NetBIOS domain without a URL or port."
            : "DNS or NetBIOS domain, without a URL or port.";

    private void ClearButton_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        ClearPasswords();
        ClearAccount();
        ResetResult();
        ActivityText.Text = "Passwords cleared";
    }

    private void ClearPasswords()
    {
        RevealPassword.IsChecked = false;
        CurrentPassword.Clear();
        NewPassword.Clear();
        ConfirmPassword.Clear();
    }

    private void ResetResult()
    {
        _report = "";
        CopyReportButton.IsEnabled = false;
        SetStatus("Ready to check", "Enter a domain, username and current or temporary password.", "", "neutral");
    }

    private void RevealPassword_Changed(object sender, RoutedEventArgs e)
    {
        var reveal = RevealPassword.IsChecked == true;
        VisiblePassword.Text = reveal ? CurrentPassword.Password : "";
        VisiblePassword.Visibility = reveal ? Visibility.Visible : Visibility.Collapsed;
        CurrentPassword.Visibility = reveal ? Visibility.Collapsed : Visibility.Visible;
        if (!RevealPassword.IsKeyboardFocusWithin) return;
        if (reveal)
        {
            VisiblePassword.Focus();
            VisiblePassword.CaretIndex = VisiblePassword.Text.Length;
        }
        else CurrentPassword.Focus();
    }

    private void VisiblePassword_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (RevealPassword.IsChecked == true && CurrentPassword.Password != VisiblePassword.Text)
            CurrentPassword.Password = VisiblePassword.Text;
    }

    private void Password_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter) return;
        e.Handled = true;
        if (e.IsRepeat || _busy || !CheckButton.IsEnabled) return;
        CheckButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent, CheckButton));
    }

    private void Password_Changed(object sender, RoutedEventArgs e)
    {
        if (!_ready) return;
        if (!_busy && ReferenceEquals(sender, CurrentPassword))
        {
            ClearAccount();
            ResetResult();
        }
        UpdateCapsLock();
        var error = InputValidator.ValidateNewPassword(CurrentPassword.Password, NewPassword.Password, ConfirmPassword.Password);
        PasswordMatchHint.Text = NewPassword.Password.Length == 0 ? "Enter and confirm a new password."
            : error ?? "Passwords match and differ from the current password.";
        PasswordMatchHint.Foreground = Brush(error == null ? "#286447" : "#6A778A");
    }

    private void UpdateCapsLock()
    {
        if (CapsLockHint != null)
            CapsLockHint.Visibility = Keyboard.IsKeyToggled(Key.CapsLock) ? Visibility.Visible : Visibility.Collapsed;
    }

    private void Window_PreviewKeyDown(object sender, KeyEventArgs e) => UpdateCapsLock();
    private void Window_PreviewKeyUp(object sender, KeyEventArgs e) => UpdateCapsLock();
    private void Window_Activated(object? sender, EventArgs e) => UpdateCapsLock();

    private void Window_Closing(object? sender, CancelEventArgs e)
    {
        if (!_busy) return;
        e.Cancel = true;
        ActivityText.Text = "Wait for the current operation before closing";
    }

    private void Window_Closed(object? sender, EventArgs e)
    {
        RememberUserName();
        ClearPasswords();
    }

    private void CopyReportButton_Click(object sender, RoutedEventArgs e)
    {
        if (_report.Length == 0 || _busy) return;
        try { Clipboard.SetText(_report); ActivityText.Text = "Report copied · no passwords included"; }
        catch (COMException) { ActivityText.Text = "Clipboard is busy. Try copying again."; }
    }

    private static string FormatDate(DateTimeOffset? date) =>
        date?.ToLocalTime().ToString("MMM d, yyyy HH:mm", DisplayCulture) ?? "Unknown";

    private static SolidColorBrush Brush(string hex) => new((Color)ColorConverter.ConvertFromString(hex));
}
