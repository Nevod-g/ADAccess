using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using ADAccess;
using ADAccess.Models;
using ADAccess.Services;

namespace ADAccess.Tests;

internal static class Program
{
    private static int _passed;
    private static int _failed;

    [STAThread]
    private static int Main(string[] args)
    {
        var application = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
        SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext(Dispatcher.CurrentDispatcher));
        Test("AD diagnostic subcodes distinguish account states", () =>
        {
            var expected = new Dictionary<string, CredentialStatus>
            {
                ["773"] = CredentialStatus.MustChangePassword, ["532"] = CredentialStatus.PasswordExpired,
                ["52e"] = CredentialStatus.InvalidCredentials, ["525"] = CredentialStatus.UserNotFound,
                ["533"] = CredentialStatus.Disabled, ["701"] = CredentialStatus.AccountExpired,
                ["775"] = CredentialStatus.LockedOut, ["530"] = CredentialStatus.LogonRestricted,
                ["531"] = CredentialStatus.LogonRestricted
            };
            foreach (var pair in expected)
            {
                var result = DirectoryErrorMapper.FromDirectoryError(unchecked((int)0x8007052e), $"80090308: LdapErr: DSID-test, comment: AcceptSecurityContext error, data {pair.Key}, v4563");
                Equal(pair.Value, result.Status);
                True(!result.IsSuccess, "A restricted login must not be reported as authenticated.");
            }
        });
        Test("Malformed diagnostics do not invent password-change requirements", () =>
        {
            Equal(CredentialStatus.InvalidCredentials, DirectoryErrorMapper.FromDirectoryError(unchecked((int)0x8007052e), "data 773wrong,").Status);
            Equal(CredentialStatus.Error, DirectoryErrorMapper.FromDirectoryError(unchecked((int)0x8009030c), "data ffffffffffffffffff,").Status);
            Equal(CredentialStatus.MustChangePassword, DirectoryErrorMapper.FromDirectoryError(unchecked((int)0x80070773), null).Status);
            Equal(CredentialStatus.ServerUnavailable, DirectoryErrorMapper.FromDirectoryError(unchecked((int)0x8007203a), null).Status);
        });
        Test("Target and identity validation prevent ambiguous account changes", () =>
        {
            True(InputValidator.ValidateCredentials(Settings(), "old") == null);
            True(InputValidator.ValidateCredentials(Settings() with { UserName = "user@example.invalid" }, "old") != null);
            True(InputValidator.ValidateCredentials(Settings() with { UserName = "DOMAIN\\user" }, "old") != null);
            True(InputValidator.ValidateCredentials(Settings(), "") != null);
            True(InputValidator.ValidateCredentials(Settings(), "old\0password") != null);
            True(InputValidator.ValidateTarget(Settings() with { Domain = "LDAP://example.invalid/path" }) != null);
            True(InputValidator.ValidateTarget(Settings() with { Server = "server:389" }) != null);
        });
        Test("New password validation preserves spaces and enforces confirmation", () =>
        {
            True(InputValidator.ValidateNewPassword("old", "new", "different") != null);
            True(InputValidator.ValidateNewPassword("old", "old", "old") != null);
            True(InputValidator.ValidateNewPassword("old", " new ", " new ") == null);
            True(InputValidator.ValidateNewPassword("old", " new ", "new") != null);
        });
        Test("LDAP filter escaping prevents wildcard and filter injection", () =>
            Equal(@"a\2a\29\28x=\5c\00", ActiveDirectoryService.EscapeLdapFilter("a*)(x=\\\0")));
        Test("AD timestamp sentinel values never become expiry dates", () =>
        {
            True(ActiveDirectoryService.FromFileTime(0) == null);
            True(ActiveDirectoryService.FromFileTime(long.MaxValue) == null);
            True(ActiveDirectoryService.FromFileTime(null) == null);
            var date = new DateTime(2027, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            Equal(date, ActiveDirectoryService.FromFileTime(date.ToFileTimeUtc())!.Value.UtcDateTime);
        });
        Test("Password change calls the Windows API once without a preliminary LDAP bind", () =>
        {
            var api = new FakePasswordApi();
            var service = new ActiveDirectoryService(api);
            var result = service.ChangePasswordAsync(Settings() with { Server = "dc01.example.invalid" }, "old test secret", "new test secret").GetAwaiter().GetResult();
            True(result.Success);
            Equal(1, api.Calls);
            Equal("dc01.example.invalid", api.Target);
            Equal("test.user", api.UserName);
            Equal("old test secret", api.OldPassword);
            Equal("new test secret", api.NewPassword);
            var invalid = service.ChangePasswordAsync(Settings(), "", "new").GetAwaiter().GetResult();
            True(!invalid.Success);
            Equal(1, api.Calls);
        });
        Test("Policy and old-password rejections never appear as success", () =>
        {
            foreach (uint code in new uint[] { 5, 86, 1325, 2244, 2245, 2246, 1909, 1722, 2221, 99999 })
                True(!DirectoryErrorMapper.FromPasswordChangeStatus(code).Success);
            True(DirectoryErrorMapper.FromPasswordChangeStatus(2245).Title.Contains("политикой"));
        });
        Test("Temporary password opens the change form without changing anything", () =>
        {
            var service = new FakeDirectoryService { CredentialResult = MustChange() };
            var window = CreateWindow(service);
            Click(window, "CheckButton");
            Equal(Visibility.Visible, Find<StackPanel>(window, "PasswordChangePanel").Visibility);
            True(Find<TextBlock>(window, "StatusTitle").Text.Contains("временный"));
            Equal(1, service.CheckCalls);
            Equal(0, service.ChangeCalls);
            True(Find<Button>(window, "CheckButton").IsEnabled);
            window.Close();
        });
        Test("Invalid confirmation cannot trigger a password change", () =>
        {
            var service = new FakeDirectoryService();
            var window = CreateWindow(service);
            Find<PasswordBox>(window, "NewPassword").Password = "new test secret";
            Find<PasswordBox>(window, "ConfirmPassword").Password = "different";
            Click(window, "ChangePasswordButton");
            Equal(0, service.ChangeCalls);
            window.Close();
        });
        Test("Expired passwords open the form while disabled accounts do not", () =>
        {
            foreach (var code in new[] { "532", "533" })
            {
                var service = new FakeDirectoryService { CredentialResult = DirectoryErrorMapper.FromDirectoryError(unchecked((int)0x8007052e), $"data {code},") };
                var window = CreateWindow(service);
                Click(window, "CheckButton");
                Equal(code == "532" ? Visibility.Visible : Visibility.Collapsed,
                    Find<StackPanel>(window, "PasswordChangePanel").Visibility);
                Equal(0, service.ChangeCalls);
                window.Close();
            }
        });
        Test("Policy rejection restores controls and clears the rejected new password", () =>
        {
            var service = new FakeDirectoryService { ChangeResult = DirectoryErrorMapper.FromPasswordChangeStatus(2245) };
            var window = CreateWindow(service);
            Find<PasswordBox>(window, "NewPassword").Password = "new test secret";
            Find<PasswordBox>(window, "ConfirmPassword").Password = "new test secret";
            Click(window, "ChangePasswordButton");
            Equal(1, service.ChangeCalls);
            True(Find<TextBlock>(window, "StatusTitle").Text.Contains("политикой"));
            Equal("", Find<PasswordBox>(window, "NewPassword").Password);
            Equal("", Find<PasswordBox>(window, "ConfirmPassword").Password);
            Equal("old test secret", Find<PasswordBox>(window, "CurrentPassword").Password);
            True(Find<Button>(window, "ChangePasswordButton").IsEnabled);
            window.Close();
        });
        Test("Successful change clears all password fields without retrying login", () =>
        {
            var service = new FakeDirectoryService();
            var window = CreateWindow(service);
            Find<PasswordBox>(window, "NewPassword").Password = "new test secret";
            Find<PasswordBox>(window, "ConfirmPassword").Password = "new test secret";
            Click(window, "ChangePasswordButton");
            Equal(1, service.ChangeCalls);
            Equal(0, service.CheckCalls);
            foreach (var name in new[] { "CurrentPassword", "NewPassword", "ConfirmPassword" })
                Equal("", Find<PasswordBox>(window, name).Password);
            True(Find<Button>(window, "CheckButton").IsEnabled);
            window.Close();
        });
        Test("Unexpected failures restore controls and progress state", () =>
        {
            var service = new FakeDirectoryService { CheckException = new InvalidOperationException("do not export this secret") };
            var window = CreateWindow(service);
            Click(window, "CheckButton");
            True(Find<Button>(window, "CheckButton").IsEnabled);
            Equal(Visibility.Hidden, Find<ProgressBar>(window, "BusyProgress").Visibility);
            True(!Find<TextBlock>(window, "StatusMessage").Text.Contains("secret"));
            window.Close();
        });
        Test("Pending requests disable controls and cannot be submitted twice", () =>
        {
            var pending = new TaskCompletionSource<CredentialResult>(TaskCreationOptions.RunContinuationsAsynchronously);
            var service = new FakeDirectoryService { PendingCheck = pending.Task };
            var window = CreateWindow(service);
            Click(window, "CheckButton");
            True(!Find<Button>(window, "CheckButton").IsEnabled);
            Click(window, "CheckButton");
            Equal(1, service.CheckCalls);
            pending.SetResult(MustChange());
            PumpUntil(() => Find<Button>(window, "CheckButton").IsEnabled);
            Equal(Visibility.Visible, Find<StackPanel>(window, "PasswordChangePanel").Visibility);
            window.Close();
        });
        Test("Changing identity clears secrets and stale account data", () =>
        {
            var service = new FakeDirectoryService { CredentialResult = Success() };
            var window = CreateWindow(service);
            Click(window, "CheckButton");
            Equal("Test User", Find<TextBlock>(window, "AccountDisplayName").Text);
            Find<TextBox>(window, "UserName").Text = "other.user";
            Equal("", Find<PasswordBox>(window, "CurrentPassword").Password);
            Equal("—", Find<TextBlock>(window, "AccountDisplayName").Text);
            True(!Find<Button>(window, "CopyReportButton").IsEnabled);
            window.Close();
        });
        Test("Diagnostic report contains result codes and no password values", () =>
        {
            var report = DiagnosticReport.ForCredentials(Settings(), MustChange()) +
                DiagnosticReport.ForPasswordChange(Settings(), DirectoryErrorMapper.FromPasswordChangeStatus(0));
            True(report.Contains("773"));
            True(report.Contains("example.invalid"));
            True(!report.Contains("old test secret") && !report.Contains("new test secret"));
        });
        Test("Editing the current password invalidates the previous result", () =>
        {
            var service = new FakeDirectoryService();
            var window = CreateWindow(service);
            Click(window, "CheckButton");
            True(Find<Button>(window, "CopyReportButton").IsEnabled);
            Find<PasswordBox>(window, "CurrentPassword").Password = "other test secret";
            Equal("—", Find<TextBlock>(window, "AccountDisplayName").Text);
            True(!Find<Button>(window, "CopyReportButton").IsEnabled);
            window.Close();
        });
        Test("Network diagnostics do not perform authentication", () =>
        {
            var service = new FakeDirectoryService();
            var window = CreateWindow(service);
            Click(window, "NetworkNavigation");
            Click(window, "NetworkButton");
            Equal(1, service.NetworkCalls);
            Equal(0, service.CheckCalls);
            Equal(0, service.ChangeCalls);
            Equal("Порт доступен", Find<TextBlock>(window, "NetworkLdap").Text);
            window.Close();
        });

        if (args.Length == 2 && args[0] == "--render")
            Test("Render initial, temporary-password, success and network views", () => RenderViews(args[1]));
        Console.WriteLine($"Passed: {_passed}; failed: {_failed}. All tests use local fakes; no AD requests were sent.");
        application.Shutdown();
        return _failed == 0 ? 0 : 1;
    }

    private static ConnectionSettings Settings() => new("example.invalid", "test.user");
    private static CredentialResult MustChange() => DirectoryErrorMapper.FromDirectoryError(unchecked((int)0x8007052e), "data 773, v4563");
    private static CredentialResult Success() => new(CredentialStatus.Success, "Учётные данные подтверждены",
        "Контроллер домена принял логин и пароль.", "LDAP bind OK",
        new AccountDetails("Test User", "test.user@example.invalid", "dc01.example.invalid", DateTimeOffset.Now.AddDays(-25), DateTimeOffset.Now.AddDays(5), false));

    private static MainWindow CreateWindow(FakeDirectoryService service)
    {
        var window = new MainWindow(service);
        Find<TextBox>(window, "DomainName").Text = "example.invalid";
        Find<TextBox>(window, "UserName").Text = "test.user";
        Find<PasswordBox>(window, "CurrentPassword").Password = "old test secret";
        return window;
    }

    private static void RenderViews(string directory)
    {
        Directory.CreateDirectory(directory);
        var service = new FakeDirectoryService { CredentialResult = MustChange() };
        var window = CreateWindow(service);
        window.WindowStartupLocation = WindowStartupLocation.Manual;
        window.Left = -30000;
        window.Top = -30000;
        window.ShowInTaskbar = false;
        window.ShowActivated = false;
        window.Show();
        Find<PasswordBox>(window, "CurrentPassword").Clear();
        Render(window, Path.Combine(directory, "01-start.png"), 1204, 820);
        Find<PasswordBox>(window, "CurrentPassword").Password = "old test secret";
        Click(window, "CheckButton");
        Render(window, Path.Combine(directory, "02-temporary-password.png"), 1204, 820);
        Render(window, Path.Combine(directory, "03-minimum-size.png"), 1064, 700);
        service.CredentialResult = Success();
        Click(window, "CheckButton");
        Render(window, Path.Combine(directory, "04-success.png"), 1204, 820);
        Click(window, "NetworkNavigation");
        Click(window, "NetworkButton");
        Render(window, Path.Combine(directory, "05-network.png"), 1204, 820);
        window.Close();
    }

    private static void Render(MainWindow window, string path, int width, int height)
    {
        window.Width = width + 16;
        window.Height = height + 39;
        var content = (FrameworkElement)window.Content;
        content.Measure(new Size(width, height));
        content.Arrange(new Rect(0, 0, width, height));
        content.UpdateLayout();
        var frame = new DispatcherFrame();
        Dispatcher.CurrentDispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, new Action(() => frame.Continue = false));
        Dispatcher.PushFrame(frame);
        content.Measure(new Size(width, height));
        content.Arrange(new Rect(0, 0, width, height));
        content.UpdateLayout();
        var image = new RenderTargetBitmap(width, height, 96, 96, PixelFormats.Pbgra32);
        image.Render(content);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(image));
        using var stream = File.Create(path);
        encoder.Save(stream);
    }

    private static T Find<T>(MainWindow window, string name) where T : class =>
        window.FindName(name) as T ?? throw new InvalidOperationException($"Control not found: {name}");
    private static void Click(MainWindow window, string name) =>
        Find<System.Windows.Controls.Primitives.ButtonBase>(window, name).RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Primitives.ButtonBase.ClickEvent));

    private static void PumpUntil(Func<bool> complete)
    {
        var timer = Stopwatch.StartNew();
        while (!complete())
        {
            if (timer.Elapsed > TimeSpan.FromSeconds(5)) throw new TimeoutException("UI continuation did not complete.");
            var frame = new DispatcherFrame();
            Dispatcher.CurrentDispatcher.BeginInvoke(DispatcherPriority.Background, new Action(() => frame.Continue = false));
            Dispatcher.PushFrame(frame);
            Thread.Sleep(1);
        }
    }

    private static void Test(string name, Action test)
    {
        try { test(); _passed++; Console.WriteLine($"PASS {name}"); }
        catch (Exception ex) { _failed++; Console.WriteLine($"FAIL {name}: {ex.GetType().Name}: {ex.Message}"); }
    }
    private static void True(bool condition, string message = "Assertion failed")
    { if (!condition) throw new InvalidOperationException(message); }
    private static void Equal<T>(T expected, T actual)
    { if (!EqualityComparer<T>.Default.Equals(expected, actual)) throw new InvalidOperationException($"Expected {expected}; got {actual}."); }

    private sealed class FakePasswordApi : IPasswordChangeApi
    {
        public int Calls;
        public string? Target, UserName, OldPassword, NewPassword;
        public uint ChangePassword(string target, string user, string oldPassword, string newPassword)
        { Calls++; Target = target; UserName = user; OldPassword = oldPassword; NewPassword = newPassword; return 0; }
    }

    private sealed class FakeDirectoryService : IDirectoryService
    {
        public int CheckCalls, ChangeCalls, NetworkCalls;
        public CredentialResult CredentialResult = Success();
        public PasswordChangeResult ChangeResult = DirectoryErrorMapper.FromPasswordChangeStatus(0);
        public Exception? CheckException;
        public Task<CredentialResult>? PendingCheck;
        public Task<CredentialResult> CheckCredentialsAsync(ConnectionSettings settings, string password)
        {
            CheckCalls++;
            return PendingCheck ?? (CheckException == null ? Task.FromResult(CredentialResult) : Task.FromException<CredentialResult>(CheckException));
        }
        public Task<PasswordChangeResult> ChangePasswordAsync(ConnectionSettings settings, string currentPassword, string newPassword)
        { ChangeCalls++; return Task.FromResult(ChangeResult); }
        public Task<NetworkResult> CheckNetworkAsync(ConnectionSettings settings)
        { NetworkCalls++; return Task.FromResult(new NetworkResult(settings.Target, true, "192.0.2.10", true, true, 42)); }
    }
}
