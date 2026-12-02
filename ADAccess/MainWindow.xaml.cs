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
    private readonly IDirectoryService _service;
    private bool _ready;
    private bool _busy;
    private string _report = "";

    public MainWindow() : this(new ActiveDirectoryService()) { }

    public MainWindow(IDirectoryService service)
    {
        _service = service ?? throw new ArgumentNullException(nameof(service));
        InitializeComponent();
        try
        {
            DomainName.Text = IPGlobalProperties.GetIPGlobalProperties().DomainName;
        }
        catch (NetworkInformationException) { }
        if (string.IsNullOrWhiteSpace(DomainName.Text) &&
            !string.Equals(Environment.UserDomainName, Environment.MachineName, StringComparison.OrdinalIgnoreCase))
            DomainName.Text = Environment.UserDomainName;
        DetectedDomainHint.Text = DomainName.Text.Length > 0
            ? "Подставлен домен из окружения."
            : "Домен не определён. Укажите его вручную.";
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
        await RunOperationAsync("Проверяем учётные данные…", async () =>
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
        await RunOperationAsync("Меняем пароль. Дождитесь ответа контроллера…", async () =>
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
        await RunOperationAsync("Проверяем DNS и доступность служб…", async () =>
        {
            var result = await _service.CheckNetworkAsync(settings);
            NetworkHost.Text = result.Host;
            NetworkDns.Text = result.DnsResolved ? result.Addresses : "Не удалось разрешить имя узла";
            NetworkLdap.Text = result.LdapReachable ? "Порт доступен" : "Порт недоступен или превышено время ожидания";
            NetworkSmb.Text = result.PasswordServiceReachable ? "Порт доступен" : "Порт недоступен или превышено время ожидания";
            var healthy = result.DnsResolved && result.LdapReachable && result.PasswordServiceReachable;
            SetStatus(healthy ? "Сетевые службы доступны" : "Проверьте подключение к домену",
                healthy ? "DNS, LDAP и SMB доступны на выбранном узле. Учётные данные при этой проверке не использовались."
                    : "Проверьте корпоративную сеть или VPN, DNS и имя контроллера. Ниже показаны результаты каждой проверки.",
                $"{result.ElapsedMilliseconds} мс · {result.Host}", healthy ? "success" : "warning");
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
            ActivityText.Text = $"Завершено в {DateTime.Now:HH:mm:ss} · автоматических повторов нет";
        }
        catch (Exception ex)
        {
            // Raw exception text is not shown or exported: third-party/native messages
            // are not a reliable place to redact secrets.
            var result = new CredentialResult(CredentialStatus.Error, "Операция не завершена",
                "Не удалось получить ответ. Если выполнялась смена пароля, его состояние нужно уточнить перед повтором.",
                $"HRESULT 0x{ex.HResult:X8}");
            SetStatus(result.Title, result.Message, result.Code, "error");
            _report = DiagnosticReport.ForCredentials(GetSettings(), result);
            ActivityText.Text = "Операция завершилась с ошибкой";
        }
        finally
        {
            SetBusy(false);
        }
    }

    private void SetBusy(bool value)
    {
        _busy = value;
        ConnectionForm.IsEnabled = !value;
        NavigationPanel.IsEnabled = !value;
        PasswordChangeForm.IsEnabled = !value;
        AccountPanel.IsEnabled = !value;
        NetworkButton.IsEnabled = !value;
        CopyReportButton.IsEnabled = !value && _report.Length > 0;
        BusyProgress.Visibility = value ? Visibility.Visible : Visibility.Hidden;
    }

    private void SetStatus(string title, string message, string code, string tone)
    {
        var (background, border, foreground, label) = tone switch
        {
            "success" => ("#EAF6EF", "#C9E7D5", "#286447", "ОПЕРАЦИЯ УСПЕШНА"),
            "warning" => ("#FFF5DF", "#F0D8A5", "#8B601B", "ТРЕБУЕТСЯ ВНИМАНИЕ"),
            "error" => ("#FFF0F0", "#F0D0D0", "#A13E43", "ПРОВЕРЬТЕ РЕЗУЛЬТАТ"),
            _ => ("#EAF0FB", "#D5E1F7", "#486AA4", "ГОТОВО К ПРОВЕРКЕ")
        };
        StatusCard.Background = Brush(background);
        StatusCard.BorderBrush = Brush(border);
        StatusEyebrow.Foreground = Brush(foreground);
        StatusEyebrow.Text = label;
        StatusTitle.Text = title;
        StatusMessage.Text = message;
        StatusCode.Text = code;
        StatusCode.Visibility = code.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
    }

    private void ShowAccount(AccountDetails account)
    {
        AccountIntroText.Text = "Сведения получены с контроллера домена.";
        AccountDisplayName.Text = account.DisplayName;
        AccountPrincipalName.Text = account.PrincipalName;
        AccountController.Text = account.DomainController;
        AccountLastSet.Text = account.PasswordLastSet?.ToLocalTime().ToString("g", CultureInfo.GetCultureInfo("ru-RU")) ?? "Неизвестно";
        AccountExpiry.Text = account.PasswordNeverExpires ? "Срок не ограничен"
            : account.PasswordExpiresAt?.ToLocalTime().ToString("g", CultureInfo.GetCultureInfo("ru-RU")) ?? "Неизвестно";
        var warning = account.Warning;
        if (!account.PasswordNeverExpires && account.PasswordExpiresAt is { } expiry)
        {
            var days = (expiry - DateTimeOffset.Now).TotalDays;
            if (days <= 0)
                warning = "Каталог сообщает, что срок пароля истёк. Смените его до следующего входа.";
            else if (days <= 7)
                warning = $"Пароль истечёт менее чем через {Math.Ceiling(days):0} дн. Рекомендуем сменить его заранее.";
        }
        AccountWarning.Text = warning ?? "";
        AccountWarning.Visibility = warning == null ? Visibility.Collapsed : Visibility.Visible;
    }

    private void ClearAccount()
    {
        AccountIntroText.Text = "Данные появятся после успешного входа.";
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
        PageTitle.Text = section switch { "change" => "Смена пароля", "network" => "Диагностика подключения", _ => "Проверка учётной записи" };
        PageSubtitle.Text = section switch
        {
            "change" => "Замените временный, истёкший или текущий пароль.",
            "network" => "Убедитесь, что нужные службы доступны в вашей сети.",
            _ => "Проверьте доступ и узнайте, требуется ли смена пароля."
        };
    }

    private void CheckNavigation_Click(object sender, RoutedEventArgs e) { if (!_busy) ShowSection("check"); }
    private void ChangeNavigation_Click(object sender, RoutedEventArgs e) { if (!_busy) ShowSection("change"); }
    private void NetworkNavigation_Click(object sender, RoutedEventArgs e) { if (!_busy) ShowSection("network"); }

    private void ShowValidation(string message)
    {
        SetStatus("Проверьте введённые данные", message, "", "warning");
        _report = "";
        CopyReportButton.IsEnabled = false;
    }

    private void Identity_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (!_ready || _busy) return;
        ClearPasswords();
        ClearAccount();
        ResetResult();
        NetworkHost.Text = "—";
        NetworkDns.Text = NetworkLdap.Text = NetworkSmb.Text = "Не проверено";
    }

    private void ClearButton_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        ClearPasswords();
        ClearAccount();
        ResetResult();
        ActivityText.Text = "Пароли очищены";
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
        SetStatus("Начните с учётных данных",
            "Введите домен, имя пользователя и пароль. Результат появится здесь — вместе с понятным следующим шагом.", "", "neutral");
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
        PasswordMatchHint.Text = NewPassword.Password.Length == 0 ? "Введите новый пароль дважды."
            : error ?? "Пароли совпадают и отличаются от текущего.";
        PasswordMatchHint.Foreground = Brush(error == null ? "#286447" : "#68768B");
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
        ActivityText.Text = "Дождитесь завершения операции перед закрытием окна";
    }

    private void Window_Closed(object? sender, EventArgs e) => ClearPasswords();

    private void CopyReportButton_Click(object sender, RoutedEventArgs e)
    {
        if (_report.Length == 0 || _busy) return;
        try { Clipboard.SetText(_report); ActivityText.Text = "Отчёт скопирован · пароли не включены"; }
        catch (COMException) { ActivityText.Text = "Буфер обмена занят. Попробуйте скопировать отчёт ещё раз."; }
    }

    private static SolidColorBrush Brush(string hex) => new((Color)ColorConverter.ConvertFromString(hex));
}
