<img src="ADAccess/Assets/AppIcon.png" alt="AD Access icon" width="64" />

# AD Access

A compact Windows desktop tool for checking **Active Directory credentials**, understanding account restrictions and changing a current, temporary or expired password.

Built with **WPF and .NET 10**. No RSAT installation or third-party NuGet packages are required.

[Russian documentation](README.ru.md)

## Features

- Check a domain username and password with a single request.
- Recognize required password changes, expired passwords, locked or disabled accounts, expired accounts and sign-in restrictions.
- Open the password-change form when AD requires a new password.
- Change your own password using the current or temporary password.
- View account details, the responding controller, the last password-change date and the effective password expiry date.
- Warn when a password expires within seven days.
- Check DNS, LDAP and SMB connectivity without sending credentials.
- Copy an English diagnostic report that excludes passwords.

The interface uses a shared connection form and three compact tabs: **Account**, **Change Password** and **Network**. The default window is 900 × 580; it can be reduced to 800 × 540. Buttons, tabs and field labels use title case; hints and messages use sentence case.

![AD Access account details](docs/screenshots/account.png)

*Screenshot uses offline demo data.*

## Requirements

- Windows with network or VPN access to an Active Directory Domain Services environment.
- **.NET 10 Desktop Runtime** for running a framework-dependent build.
- **.NET 10 SDK** for building the application.

This tool targets **AD DS**, not Microsoft Entra ID or arbitrary LDAP directories.

## Build and run

From the repository root:

```powershell
dotnet build .\ADAccess.sln -c Release
.\ADAccess\bin\Release\net10.0-windows\ADAccess.exe
```

The solution, main assembly and root namespace are named `ADAccess`. The product name is **AD Access**.

## Check credentials

Each **Check Access** replaces the local diagnostic log at `%LOCALAPPDATA%\ADAccess\Logs\check-access.log`. The file mirrors the **Log** tab and remains available after closing the app. It includes workstation, build, timestamps with UTC offset, LDAP diagnostics and any returned account details. **Clear Log** clears both copies.

1. Enter the DNS or NetBIOS domain name.
2. Enter the **short AD username (sAMAccountName)**, such as `j.smith`.
3. Enter the current or temporary password in **Password**.
4. Select **Check Access** or press Enter in **Password**.

**Username** is an editable drop-down list. Completed entries are remembered when you leave the field, open the list or submit a credential check or password change, even if the request does not succeed. Each username and domain pair is saved in the Windows user profile for future sessions. Selecting an entry fills both fields. Pairs are compared without regard to case. Selecting or editing a username preserves the entered passwords and resets previous results.

Enter the domain separately. Email/UPN and `DOMAIN\user` are not supported as input usernames; the application never guesses sAMAccountName from an email address. The UPN returned by AD is shown in account details.

The default domain comes from the PC's DNS settings. If it is empty, the current Windows sign-in domain is used unless the account is local. **Username** starts with the current Windows username; **Password** and **Domain Controller** start empty. Verify the suggested domain before checking credentials. To target a specific controller, expand **Domain Controller** and enter its hostname without a URL, path or port. The controller must belong to the selected domain. Diagnostic reports include the entered username and target, without passwords.

## Change a password

When AD reports that a password must change or has expired, open the **Change Password** tab. Enter and confirm a new password, then select **Change Password**.

The tab is also available manually. A successful preliminary credential check is not required: an expired password may be rejected for sign-in but still be valid for changing the password.

This is a self-service password change that requires the existing password, not an administrative reset. The controller enforces length, complexity, history and minimum-age policy. Password fields are cleared after a confirmed successful change. Enter the new password and run a separate check if needed.

## Account status

AD diagnostic subcodes are interpreted separately from the LDAP result code:

| AD subcode (hex) | Meaning |
| --- | --- |
| `773` | Password change required at next sign-in |
| `532` | Password expired |
| `52e` | Credentials not accepted |
| `525` | User not found |
| `533` | Account disabled |
| `701` | Account expired |
| `775` | Account locked |
| `530` / `531` | Sign-in time or workstation restriction |

If AD does not provide a specific subcode, the application shows a known Windows error or a general result. It does not infer that a password change is required.

## Connections and privacy

- Credential checks use the same ADSI bind as ADB: the selected LDAP target, the short username and the default DirectoryEntry authentication options.
- Password changes use Windows `NetUserChangePassword`, without a preliminary LDAP bind. The account needs the right to change its own password and access to the controller's Windows services.
- Network diagnostics check DNS, TCP 389 (LDAP) and TCP 445 (SMB). Open ports do not prove that all required SMB/RPC operations or permissions are available. Specify a controller for a targeted check.
- Missing optional account attributes do not invalidate an accepted password. An unknown expiry date is shown as unknown, not as a non-expiring password.
- Passwords are not written to disk, settings, reports or application logs. They remain in memory while an operation is running.
- Reports contain the domain, username and directory details. Share them only with the appropriate support team.
- No automatic retries or background sign-in checks are performed. Controls are restored after every operation.
- Closing is deferred while a request is running. Closing a window cannot cancel a submitted password change. ADSI and NetAPI network timeouts are controlled by Windows.

## Offline checks

Run the executable test suite without external test packages:

```powershell
dotnet run --project .\ADAccess.Tests\ADAccess.Tests.csproj -c Release
```

To also render the main UI states at the default and minimum window sizes:

```powershell
dotnet run --project .\ADAccess.Tests\ADAccess.Tests.csproj -c Release -- --render .\artifacts\ui
```

The suite uses local fakes; it does not authenticate against AD or change a domain password. It covers diagnostic codes, validation, policy errors, LDAP escaping, FILETIME sentinels, single-call password changes, tab selection during checks, secret clearing, exception recovery and duplicate-submission prevention.

Real-domain acceptance requires a dedicated test account to verify forced-change, expiry, policy rejection and successful password-change scenarios in your own network.

## Manual verification record

On 2026-12-08, the maintainer confirmed successful manual verification of source revision [`175a7f2`](https://github.com/Nevod-g/ADAccess/commit/175a7f20a183b3a6aa4b220236dc0bb0cbb68cb2) in a real Active Directory environment:

- **Check Access** accepted the credentials with both the NetBIOS domain name `IPG-DOMAIN` and the DNS domain name `ipgphotonics.com`.
- **Change Password** completed successfully.

## Icon assets

- [512 × 512 PNG](ADAccess/Assets/AppIcon.png), with transparency, retained as a source asset.
- [Windows ICO](ADAccess/Assets/AppIcon.ico), with 16, 20, 24, 32, 40, 48, 64, 128 and 256 pixel frames.
- [Image-generation prompt](ADAccess/Assets/AppIcon.prompt.txt).

The ICO is used by the executable, window and taskbar.

## Related projects and protocol references

Related projects informed the workflows; their code and dependencies were not copied:

- [DirectoryLib](https://github.com/westerndigitalcorporation/DirectoryLib): distinct credential and account states.
- [LDAP Tool Box Self Service Password](https://github.com/ltb-project/self-service-password): self-service password changes and policy feedback.
- [PassPort](https://github.com/hanej/PassPort): password expiry and effective-policy workflows.
- [PassCore](https://github.com/unosquare/passcore): an archived AD password-change interface.

Protocol documentation:

- [NetUserChangePassword](https://learn.microsoft.com/en-us/windows/win32/api/lmaccess/nf-lmaccess-netuserchangepassword)
- [ADSI Win32 error codes](https://learn.microsoft.com/en-us/windows/win32/adsi/win32-error-codes)
- [Windows error codes 1700–3999](https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--1700-3999-)
- [Computed password expiry](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/f9e9b7e2-c7ac-4db6-ba38-71d9696981e9)
- [pwdLastSet](https://learn.microsoft.com/en-us/windows/win32/adschema/a-pwdlastset)
