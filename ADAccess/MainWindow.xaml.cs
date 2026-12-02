using System;
using System.ComponentModel;
using System.Globalization;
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
    private readonly string _detectedDomain;
    private bool _ready;
    private bool _busy;
    private string _report = "";

    public MainWindow() : this(new ActiveDirectoryService()) { }

    public MainWindow(IDirectoryService service)
    {
        _service = service ?? throw new ArgumentNullException(nameof(service));
        InitializeComponent();
        try { DomainName.Text = IPGlobalProperties.GetIPGlobalProperties().DomainName; }
        catch (NetworkInformationException) { }
        if (string.IsNullOrWhiteSpace(DomainName.Text) &&
            !string.Equals(Environment.UserDomainName, Environment.MachineName, StringComparison.OrdinalIgnoreCase))
            DomainName.Text = Environment.UserDomainName;
        _detectedDomain = DomainName.Text;
        UpdateDomainHint();
        UserName.Text = Environment.UserName;
        _ready = true;
        UpdateCapsLock();
    }

    private ConnectionSettings GetSettings() => new(DomainName.Text.Trim(), UserName.Text.Trim(), ServerName.Text.Trim());

    private async void CheckButton_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        var settings = GetSettings();
        var password = CurrentPassword.Password;
        var error = InputValidator.ValidateCredentials(settings, password);
        if (error != null) { ShowValidation(error); return; }
        ClearAccount();
        await RunOperationAsync("Checking credentials...", async () =>
        {
            var result = await _service.CheckCredentialsAsync(settings, password);
            SetStatus(result.Title, result.Message, result.Code,
                result.IsSuccess ? "success" : result.NeedsPasswordChange ? "warning" : "error");
            if (result.Account != null) ShowAccount(result.Account);
            ShowSection(result.NeedsPasswordChange ? "change" : "check");
            _report = DiagnosticReport.ForCredentials(settings, result);
        });
    }

    private async void ChangePasswordButton_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        var settings = GetSettings();
        var current = CurrentPassword.Password;
        var password = NewPassword.Password;
        var error = InputValidator.ValidateCredentials(settings, current)
            ?? InputValidator.ValidateNewPassword(current, password, ConfirmPassword.Password);
        if (error != null) { ShowValidation(error); return; }
        await RunOperationAsync("Changing password. Waiting for the controller...", async () =>
        {
            var result = await _service.ChangePasswordAsync(settings, current, password);
            ClearAccount();
            SetStatus(result.Title, result.Message, result.Code, result.Success ? "success" : "warning");
            _report = DiagnosticReport.ForPasswordChange(settings, result);
            NewPassword.Clear();
            ConfirmPassword.Clear();
            if (result.Success)
            {
                CurrentPassword.Clear();
                ShowSection("check");
            }
        });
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

    private async Task RunOperationAsync(string activity, Func<Task> operation)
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
        CheckNavigation.IsChecked = section == "check";
        ChangeNavigation.IsChecked = section == "change";
        NetworkNavigation.IsChecked = section == "network";
    }

    private void CheckNavigation_Click(object sender, RoutedEventArgs e) { if (!_busy) ShowSection("check"); }
    private void ChangeNavigation_Click(object sender, RoutedEventArgs e) { if (!_busy) ShowSection("change"); }
    private void NetworkNavigation_Click(object sender, RoutedEventArgs e) { if (!_busy) ShowSection("network"); }

    private void ShowValidation(string message)
    {
        SetStatus("Check your input", message, "", "warning");
        _report = "";
        CopyReportButton.IsEnabled = false;
    }

    private void Identity_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (!_ready || _busy) return;
        ClearPasswords();
        ClearAccount();
        ResetResult();
        UpdateDomainHint();
        NetworkHost.Text = "—";
        NetworkDns.Text = NetworkLdap.Text = NetworkSmb.Text = "Not checked";
    }

    private void UpdateDomainHint() => DomainName.ToolTip =
        _detectedDomain.Length > 0 && string.Equals(DomainName.Text, _detectedDomain, StringComparison.OrdinalIgnoreCase)
            ? "Detected from this PC; verify before use. Enter a DNS or NetBIOS domain without a URL or port." : "DNS or NetBIOS domain, without a URL or port.";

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

    private void Window_Closed(object? sender, EventArgs e) => ClearPasswords();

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
