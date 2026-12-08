using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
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
        Test("Suggested domain preserves the original DNS-first startup defaults", () =>
        {
            Equal("example.invalid", DomainSuggestion.Choose("CORPORATE", "LAPTOP", "example.invalid"));
            Equal("CORPORATE", DomainSuggestion.Choose(" CORPORATE ", "LAPTOP", ""));
            Equal("example.invalid", DomainSuggestion.Choose("laptop", "LAPTOP", "example.invalid"));
            Equal("example.invalid", DomainSuggestion.Choose("", "LAPTOP", " example.invalid "));
            Equal("", DomainSuggestion.Choose("laptop", "LAPTOP", ""));
            Equal("", DomainSuggestion.Choose("LAPTOP", "LAPTOP", ""));
            Equal("", DomainSuggestion.Choose(" ", "LAPTOP", " "));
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
            True(DirectoryErrorMapper.FromPasswordChangeStatus(2245).Title.Contains("policy"));
        });
        Test("Temporary password reports the required change on the current tab", () =>
        {
            var service = new FakeDirectoryService { CredentialResult = MustChange() };
            var window = CreateWindow(service);
            Click(window, "CheckButton");
            Equal(Visibility.Collapsed, Find<StackPanel>(window, "PasswordChangePanel").Visibility);
            True(Find<TextBlock>(window, "StatusTitle").Text.Contains("required"));
            Equal(1, service.CheckCalls);
            Equal(0, service.ChangeCalls);
            True(Find<Button>(window, "CheckButton").IsEnabled);
            window.Close();
        });
        Test("Credential checks submit the selected domain and unchanged password characters", () =>
        {
            var service = new FakeDirectoryService();
            var window = CreateWindow(service);
            Find<ComboBox>(window, "DomainName").Text = "CORPORATE";
            const string password = " test secret Ж \t";
            Find<PasswordBox>(window, "CurrentPassword").Password = password;
            Click(window, "CheckButton");
            Equal(1, service.CheckCalls);
            Equal("test.user", service.LastCheckSettings!.UserName);
            Equal("CORPORATE", service.LastCheckSettings.Target);
            Equal(password, service.LastCheckPassword);
            window.Close();
        });
        Test("Enter in Password clicks Check Access with the entered credentials", () =>
        {
            var service = new FakeDirectoryService();
            var window = CreateWindow(service);
            ShowOffscreen(window);
            Equal("Password", System.Windows.Automation.AutomationProperties.GetName(Find<PasswordBox>(window, "CurrentPassword")));
            var clicks = 0;
            Find<Button>(window, "CheckButton").Click += (_, _) => clicks++;
            Click(window, "ChangeNavigation");

            True(PressKey(window, "CurrentPassword", Key.Enter).Handled);

            Equal(1, clicks);
            Equal(1, service.CheckCalls);
            Equal(0, service.ChangeCalls);
            Equal(Settings(), service.LastCheckSettings);
            Equal("old test secret", service.LastCheckPassword);
            Equal(Visibility.Visible, Find<StackPanel>(window, "PasswordChangePanel").Visibility);
            PressKey(window, "CurrentPassword", Key.A);
            Equal(1, clicks);
            window.Close();
        });
        Test("Revealing and hiding Password preserves edits and supports Enter", () =>
        {
            var service = new FakeDirectoryService();
            var window = CreateWindow(service);
            ShowOffscreen(window);
            var toggle = Find<System.Windows.Controls.Primitives.ToggleButton>(window, "RevealPassword");
            var editor = Find<TextBox>(window, "VisiblePassword");
            Equal(Visibility.Collapsed, editor.Visibility);
            toggle.IsChecked = true;
            Equal("old test secret", editor.Text);
            editor.Text = " edited secret ";
            PressKey(window, "VisiblePassword", Key.Enter);
            Equal(1, service.CheckCalls);
            Equal(editor.Text, service.LastCheckPassword);
            toggle.IsChecked = false;
            Equal("", editor.Text);
            Equal(" edited secret ", Find<PasswordBox>(window, "CurrentPassword").Password);
            toggle.IsChecked = true;
            Click(window, "ClearButton");
            Equal("", editor.Text);
            Equal(Visibility.Collapsed, editor.Visibility);
            window.Close();
        });
        Test("Log shows live diagnostics, masks the password and clears on the next check", () =>
        {
            var pending = new TaskCompletionSource<CredentialResult>(TaskCreationOptions.RunContinuationsAsynchronously);
            var service = new FakeDirectoryService { PendingCheck = pending.Task, DiagnosticLine = "LDAP diagnostic 52e: old test secret" };
            var logPath = Path.GetTempFileName();
            var window = CreateWindow(service, logPath);
            Click(window, "LogNavigation");
            Click(window, "CheckButton");
            var log = Find<TextBox>(window, "CheckLog");
            Equal(Visibility.Visible, Find<DockPanel>(window, "LogPanel").Visibility);
            True(log.Text.Contains("LDAP diagnostic 52e: [redacted]"));
            True(!log.Text.Contains("old test secret"));
            Equal(log.Text, File.ReadAllText(logPath));
            pending.SetResult(Success());
            PumpUntil(() => Find<Button>(window, "CheckButton").IsEnabled);
            Click(window, "LogNavigation");
            True(log.Text.Contains("LDAP bind OK"));
            Find<PasswordBox>(window, "CurrentPassword").Clear();
            Click(window, "CheckButton");
            True(!log.Text.Contains("52e"));
            True(log.Text.Contains("Enter the current or temporary password"));
            Equal(log.Text, File.ReadAllText(logPath));
            window.Close();
            File.Delete(logPath);
        });
        Test("Password change diagnostics preserve the access log and omit all password values", () =>
        {
            var checkPath = Path.GetTempFileName();
            var changePath = Path.GetTempFileName();
            try
            {
                var service = new FakeDirectoryService { ChangeResult = DirectoryErrorMapper.FromPasswordChangeStatus(2245) };
                var window = CreateWindow(service, checkPath, changeLogPath: changePath);
                Click(window, "CheckButton");
                var checkLog = File.ReadAllText(checkPath);
                Find<PasswordBox>(window, "NewPassword").Password = "new test secret";
                Find<PasswordBox>(window, "ConfirmPassword").Password = "confirmation test secret";
                Click(window, "ChangePasswordButton");
                var invalid = File.ReadAllText(changePath);
                True(invalid.Contains("Change Password started.") && !invalid.Contains("NetUserChangePassword"));
                True(!invalid.Contains("confirmation test secret"));
                Find<PasswordBox>(window, "ConfirmPassword").Password = "new test secret";
                Click(window, "ChangePasswordButton");
                var log = File.ReadAllText(changePath);
                Equal(Find<TextBox>(window, "CheckLog").Text, log);
                True(log.Contains("target=example.invalid, username=test.user") && log.Contains("NET_API_STATUS 2245"));
                True(!log.Contains("old test secret") && !log.Contains("new test secret"));
                Equal(checkLog, File.ReadAllText(checkPath));
                Equal(1, service.ChangeCalls);
                window.Close();
            }
            finally
            {
                File.Delete(checkPath);
                File.Delete(changePath);
            }
        });
        Test("Enter in Password uses Check Access input validation", () =>
        {
            var service = new FakeDirectoryService();
            var window = CreateWindow(service);
            ShowOffscreen(window);
            Find<PasswordBox>(window, "CurrentPassword").Clear();
            True(PressKey(window, "CurrentPassword", Key.Enter).Handled);
            Equal(0, service.CheckCalls);
            Equal("Check your input", Find<TextBlock>(window, "StatusTitle").Text);
            window.Close();
        });
        Test("Enter in Password cannot resubmit a pending credential check", () =>
        {
            var pending = new TaskCompletionSource<CredentialResult>(TaskCreationOptions.RunContinuationsAsynchronously);
            var service = new FakeDirectoryService { PendingCheck = pending.Task };
            var window = CreateWindow(service);
            ShowOffscreen(window);
            var clicks = 0;
            Find<Button>(window, "CheckButton").Click += (_, _) => clicks++;
            PressKey(window, "CurrentPassword", Key.Enter);
            True(!Find<Button>(window, "CheckButton").IsEnabled);
            PressKey(window, "CurrentPassword", Key.Enter);
            Equal(1, clicks);
            Equal(1, service.CheckCalls);
            pending.SetResult(Success());
            PumpUntil(() => Find<Button>(window, "CheckButton").IsEnabled);
            window.Close();
        });
        Test("Enter in the new-password fields does not check credentials", () =>
        {
            var service = new FakeDirectoryService();
            var window = CreateWindow(service);
            ShowOffscreen(window);
            Click(window, "ChangeNavigation");
            PressKey(window, "NewPassword", Key.Enter);
            PressKey(window, "ConfirmPassword", Key.Enter);
            Equal(0, service.CheckCalls);
            Equal(0, service.ChangeCalls);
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
        Test("Expired and disabled accounts preserve the selected tab", () =>
        {
            foreach (var code in new[] { "532", "533" })
            {
                var service = new FakeDirectoryService { CredentialResult = DirectoryErrorMapper.FromDirectoryError(unchecked((int)0x8007052e), $"data {code},") };
                var window = CreateWindow(service);
                Click(window, "CheckButton");
                Equal(Visibility.Collapsed,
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
            True(Find<TextBlock>(window, "StatusTitle").Text.Contains("policy"));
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
            Equal(Visibility.Collapsed, Find<StackPanel>(window, "PasswordChangePanel").Visibility);
            window.Close();
        });
        Test("Editing connection details preserves passwords and clears stale account data", () =>
        {
            foreach (var (field, value) in new[]
            {
                ("UserName", "other.user"),
                ("DomainName", "other.invalid"),
                ("ServerName", "dc01.example.invalid")
            })
            {
                var service = new FakeDirectoryService { CredentialResult = Success() };
                var window = CreateWindow(service);
                Find<PasswordBox>(window, "NewPassword").Password = "new test secret";
                Find<PasswordBox>(window, "ConfirmPassword").Password = "new test secret";
                Click(window, "CheckButton");
                Equal("Test User", Find<TextBlock>(window, "AccountDisplayName").Text);
                True(Find<Button>(window, "CopyReportButton").IsEnabled);

                Find<ComboBox>(window, field).Text = value;

                Equal("old test secret", Find<PasswordBox>(window, "CurrentPassword").Password);
                Equal("new test secret", Find<PasswordBox>(window, "NewPassword").Password);
                Equal("new test secret", Find<PasswordBox>(window, "ConfirmPassword").Password);
                Equal("—", Find<TextBlock>(window, "AccountDisplayName").Text);
                Equal("Ready to check", Find<TextBlock>(window, "StatusTitle").Text);
                True(!Find<Button>(window, "CopyReportButton").IsEnabled);
                Equal(1, service.CheckCalls);

                Click(window, "CheckButton");
                Equal(2, service.CheckCalls);
                Equal(new ConnectionSettings(
                    Find<ComboBox>(window, "DomainName").Text,
                    Find<ComboBox>(window, "UserName").Text,
                    Find<ComboBox>(window, "ServerName").Text), service.LastCheckSettings);
                Equal("old test secret", service.LastCheckPassword);
                window.Close();
            }
        });
        Test("Successful checks remember responding controllers by domain across sessions", () =>
        {
            var path = Path.GetTempFileName();
            try
            {
                var service = new FakeDirectoryService();
                var window = CreateWindow(service, controllerHistoryPath: path);
                var servers = Find<ComboBox>(window, "ServerName");
                var success = Success();
                service.CredentialResult = MustChange();
                Click(window, "CheckButton");
                Equal(0, servers.Items.Count);
                foreach (var host in new[] { "Unknown", "dc01.example.invalid", "DC01.example.invalid", "dc02.example.invalid" })
                {
                    service.CredentialResult = success with { Account = success.Account! with { DomainController = host } };
                    Click(window, "CheckButton");
                }
                Equal(2, servers.Items.Count);
                Equal("", servers.Text);
                window.Close();
                var next = CreateWindow(service, controllerHistoryPath: path);
                servers = Find<ComboBox>(next, "ServerName");
                Equal(2, servers.Items.Count);
                servers.SelectedItem = "dc02.example.invalid";
                Click(next, "CheckButton");
                Equal("dc02.example.invalid", service.LastCheckSettings!.Target);
                Find<ComboBox>(next, "DomainName").Text = "other.invalid";
                Equal(0, servers.Items.Count);
                Equal("", servers.Text);
                next.Close();
            }
            finally { File.Delete(path); }
        });
        Test("Domain history restores distinct submitted domains across sessions", () =>
        {
            var path = Path.GetTempFileName();
            try
            {
                var window = CreateWindow(new FakeDirectoryService(), domainHistoryPath: path);
                var domains = Find<ComboBox>(window, "DomainName");
                foreach (var name in new[] { "example.invalid", "EXAMPLE.INVALID", "EXAMPLE" })
                {
                    domains.Text = name;
                    Click(window, "CheckButton");
                }
                domains.Text = "unfinished";
                window.Close();
                var service = new FakeDirectoryService();
                var next = CreateWindow(service, domainHistoryPath: path);
                domains = Find<ComboBox>(next, "DomainName");
                Equal(2, domains.Items.Count);
                domains.SelectedItem = "EXAMPLE";
                Equal(0, service.CheckCalls);
                Click(next, "CheckButton");
                Equal("EXAMPLE", service.LastCheckSettings!.Target);
                Equal("old test secret", service.LastCheckPassword);
                next.Close();
            }
            finally { File.Delete(path); }
        });
        Test("Username history remembers completed entries without partial values or duplicates", () =>
        {
            var service = new FakeDirectoryService();
            var window = CreateWindow(service);
            ShowOffscreen(window);
            var usernames = Find<ComboBox>(window, "UserName");
            var input = (TextBox)usernames.Template.FindName("PART_EditableTextBox", usernames);
            True(usernames.IsEditable);
            Equal(256, input.MaxLength);
            var initialCount = usernames.Items.Count;

            input.Text = "f";
            input.Text = "first.user";
            Equal(initialCount, usernames.Items.Count);
            LeaveUsername(window);
            Equal("first.user", ((AccountHistoryEntry)usernames.Items[0]).Username);
            Equal(initialCount + 1, usernames.Items.Count);

            input.Text = " second.user ";
            usernames.IsDropDownOpen = true;
            True(usernames.IsDropDownOpen);
            Equal("second.user", ((AccountHistoryEntry)usernames.Items[0]).Username);
            Equal(" second.user ", usernames.Text);
            usernames.IsDropDownOpen = false;
            input.Text = " FIRST.USER ";
            LeaveUsername(window);
            input.Text = " ";
            LeaveUsername(window);
            Equal(initialCount + 2, usernames.Items.Count);
            Equal(0, service.CheckCalls);
            Equal(0, service.ChangeCalls);
            Equal("old test secret", Find<PasswordBox>(window, "CurrentPassword").Password);
            window.Close();
        });
        Test("Username history includes failed credential checks and password changes", () =>
        {
            foreach (var button in new[] { "CheckButton", "ChangePasswordButton" })
            {
                var service = new FakeDirectoryService
                {
                    CredentialResult = DirectoryErrorMapper.FromDirectoryError(unchecked((int)0x8007052e), "data 52e,"),
                    ChangeResult = DirectoryErrorMapper.FromPasswordChangeStatus(2245)
                };
                var window = CreateWindow(service);
                var usernames = Find<ComboBox>(window, "UserName");
                usernames.Text = "submitted.user";
                Find<PasswordBox>(window, "NewPassword").Password = "new test secret";
                Find<PasswordBox>(window, "ConfirmPassword").Password = "new test secret";
                Click(window, button);
                Equal(1, service.CheckCalls + service.ChangeCalls);
                Equal("submitted.user", ((AccountHistoryEntry)usernames.Items[0]).Username);
                Click(window, "ClearButton");
                True(usernames.Items.Contains(new AccountHistoryEntry("example.invalid", "submitted.user")));
                Equal("", Find<PasswordBox>(window, "CurrentPassword").Password);
                window.Close();
            }
        });
        Test("Saved domain and username pairs survive reopening and preserve entered passwords", () =>
        {
            var service = new FakeDirectoryService();
            var path = Path.GetTempFileName();
            var window = CreateWindow(service, historyPath: path);
            var usernames = Find<ComboBox>(window, "UserName");
            usernames.Text = "session.first.user";
            Click(window, "CheckButton");
            usernames.Text = "session.second.user";
            Click(window, "CheckButton");
            Find<PasswordBox>(window, "NewPassword").Password = "new test secret";
            Find<PasswordBox>(window, "ConfirmPassword").Password = "new test secret";
            True(Find<Button>(window, "CopyReportButton").IsEnabled);

            usernames.SelectedItem = new AccountHistoryEntry("example.invalid", "session.first.user");

            Equal("session.first.user", usernames.Text);
            Equal("old test secret", Find<PasswordBox>(window, "CurrentPassword").Password);
            Equal("new test secret", Find<PasswordBox>(window, "NewPassword").Password);
            Equal("new test secret", Find<PasswordBox>(window, "ConfirmPassword").Password);
            Equal("—", Find<TextBlock>(window, "AccountDisplayName").Text);
            True(!Find<Button>(window, "CopyReportButton").IsEnabled);
            Equal(2, service.CheckCalls);
            Click(window, "CheckButton");
            Equal("session.first.user", service.LastCheckSettings!.UserName);
            Equal("old test secret", service.LastCheckPassword);
            window.Close();

            var nextSession = CreateWindow(new FakeDirectoryService(), historyPath: path);
            var saved = Find<ComboBox>(nextSession, "UserName");
            True(saved.Items.Contains(new AccountHistoryEntry("example.invalid", "session.second.user")));
            Find<ComboBox>(nextSession, "DomainName").Text = "other.invalid";
            saved.Text = "session.first.user";
            Click(nextSession, "CheckButton");
            True(saved.Items.Contains(new AccountHistoryEntry("other.invalid", "session.first.user")));
            saved.SelectedItem = new AccountHistoryEntry("example.invalid", "session.first.user");
            Equal("example.invalid", Find<ComboBox>(nextSession, "DomainName").Text);
            Equal("session.first.user", saved.Text);
            nextSession.Close();
            True(!File.ReadAllText(path).Contains("test secret"));
            File.Delete(path);
        });
        Test("Diagnostic report contains result codes and no password values", () =>
        {
            var report = DiagnosticReport.ForCredentials(Settings(), MustChange()) +
                DiagnosticReport.ForPasswordChange(Settings(), DirectoryErrorMapper.FromPasswordChangeStatus(0));
            True(report.Contains("773"));
            True(report.Contains("example.invalid"));
            True(report.Contains("Username: test.user"));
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
            Equal("Reachable", Find<TextBlock>(window, "NetworkLdap").Text);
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
    private static CredentialResult Success() => new(CredentialStatus.Success, "Credentials accepted",
        "The domain controller accepted the username and password.", "LDAP bind OK",
        new AccountDetails("Test User", "test.user@example.invalid", "dc01.example.invalid", DateTimeOffset.Now.AddDays(-25), DateTimeOffset.Now.AddDays(5), false));

    private static MainWindow CreateWindow(FakeDirectoryService service, string? logPath = null, string? historyPath = null, string? changeLogPath = null, string? domainHistoryPath = null, string? controllerHistoryPath = null)
    {
        var window = new MainWindow(service, logPath, historyPath, changeLogPath, domainHistoryPath, controllerHistoryPath);
        Find<ComboBox>(window, "ServerName").ApplyTemplate();
        Find<ComboBox>(window, "UserName").ApplyTemplate();
        Find<ComboBox>(window, "DomainName").ApplyTemplate();
        Find<ComboBox>(window, "DomainName").Text = "example.invalid";
        Find<ComboBox>(window, "UserName").Text = "test.user";
        Find<PasswordBox>(window, "CurrentPassword").Password = "old test secret";
        return window;
    }

    private static void RenderViews(string directory)
    {
        Directory.CreateDirectory(directory);
        var service = new FakeDirectoryService { CredentialResult = MustChange() };
        var window = CreateWindow(service);
        ShowOffscreen(window);
        Find<PasswordBox>(window, "CurrentPassword").Clear();
        Render(window, Path.Combine(directory, "01-start.png"), 884, 541);
        Find<PasswordBox>(window, "CurrentPassword").Password = "old test secret";
        Click(window, "CheckButton");
        Click(window, "ChangeNavigation");
        Render(window, Path.Combine(directory, "02-temporary-password.png"), 884, 541);
        Render(window, Path.Combine(directory, "03-minimum-size.png"), 784, 501);
        service.CredentialResult = Success();
        Click(window, "CheckButton");
        Click(window, "CheckNavigation");
        Render(window, Path.Combine(directory, "04-success.png"), 884, 541);
        Click(window, "NetworkNavigation");
        Click(window, "NetworkButton");
        Render(window, Path.Combine(directory, "05-network.png"), 884, 541);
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

    private static void ShowOffscreen(MainWindow window)
    {
        window.WindowStartupLocation = WindowStartupLocation.Manual;
        window.Left = -30000;
        window.Top = -30000;
        window.ShowInTaskbar = false;
        window.ShowActivated = false;
        window.Show();
    }

    private static void LeaveUsername(MainWindow window) =>
        Find<ComboBox>(window, "UserName").RaiseEvent(new KeyboardFocusChangedEventArgs(
            Keyboard.PrimaryDevice, Environment.TickCount, Find<ComboBox>(window, "UserName"),
            Find<PasswordBox>(window, "CurrentPassword")) { RoutedEvent = Keyboard.LostKeyboardFocusEvent });

    private static KeyEventArgs PressKey(MainWindow window, string control, Key key)
    {
        var args = new KeyEventArgs(Keyboard.PrimaryDevice, PresentationSource.FromVisual(window), Environment.TickCount, key)
            { RoutedEvent = Keyboard.PreviewKeyDownEvent };
        Find<UIElement>(window, control).RaiseEvent(args);
        return args;
    }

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
        public string? DiagnosticLine;
        public ConnectionSettings? LastCheckSettings;
        public string? LastCheckPassword;
        public Task<CredentialResult> CheckCredentialsAsync(ConnectionSettings settings, string password, Action<string>? log = null)
        {
            CheckCalls++;
            if (DiagnosticLine != null) log?.Invoke(DiagnosticLine);
            LastCheckSettings = settings;
            LastCheckPassword = password;
            return PendingCheck ?? (CheckException == null ? Task.FromResult(CredentialResult) : Task.FromException<CredentialResult>(CheckException));
        }
        public Task<PasswordChangeResult> ChangePasswordAsync(ConnectionSettings settings, string currentPassword, string newPassword)
        { ChangeCalls++; return Task.FromResult(ChangeResult); }
        public Task<NetworkResult> CheckNetworkAsync(ConnectionSettings settings)
        { NetworkCalls++; return Task.FromResult(new NetworkResult(settings.Target, true, "192.0.2.10", true, true, 42)); }
    }
}
