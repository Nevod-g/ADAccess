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
            1907 => (CredentialStatus.MustChangePassword, "Нужно сменить временный пароль",
                "Active Directory требует сменить пароль при следующем входе. Введите новый пароль ниже и подтвердите смену."),
            1330 => (CredentialStatus.PasswordExpired, "Срок действия пароля истёк",
                "Вход с текущим паролем больше не разрешён. Его можно использовать для смены на новый пароль."),
            1326 or 86 => (CredentialStatus.InvalidCredentials, "Логин или пароль не подошли",
                "Проверьте домен, короткое имя пользователя и раскладку клавиатуры. Автоматических повторов не будет."),
            1317 or 2221 => (CredentialStatus.UserNotFound, "Пользователь не найден",
                "Проверьте короткое имя пользователя и выбранный домен."),
            1909 => (CredentialStatus.LockedOut, "Учётная запись заблокирована",
                "Обратитесь в поддержку или дождитесь снятия блокировки по правилам домена. Повторные попытки сейчас не помогут."),
            1331 => (CredentialStatus.Disabled, "Учётная запись отключена",
                "Для восстановления доступа обратитесь к администратору домена."),
            1793 => (CredentialStatus.AccountExpired, "Срок действия учётной записи истёк",
                "Смена пароля не продлевает срок действия учётной записи. Обратитесь к администратору."),
            1327 or 1328 or 1329 or 1385 => (CredentialStatus.LogonRestricted, "Вход ограничен политикой",
                "Вход может быть ограничен временем, рабочей станцией или способом аутентификации. Обратитесь в поддержку."),
            53 or 64 or 121 or 1231 or 1355 or 1460 or 1722 or 1727 or 8250 =>
                (CredentialStatus.ServerUnavailable, "Нет связи с контроллером домена",
                "Проверьте подключение к корпоративной сети или VPN, DNS и имя контроллера. Откройте диагностику сети."),
            _ => (CredentialStatus.Error, "Не удалось завершить проверку",
                "Каталог не сообщил однозначную причину. Скопируйте отчёт с кодом ошибки для поддержки.")
        };
        return new CredentialResult(status, title, message, reference);
    }

    public static PasswordChangeResult FromPasswordChangeStatus(uint code)
    {
        var (success, title, message) = code switch
        {
            0 => (true, "Пароль успешно изменён", "Используйте новый пароль при следующем входе. При необходимости выполните новую проверку вручную."),
            86 or 1326 => (false, "Текущий пароль не подошёл", "Проверьте текущий или временный пароль слева. Повторная попытка автоматически не выполняется."),
            1324 or 1325 or 2244 or 2245 or 2246 => (false, "Пароль отклонён политикой домена",
                "Учитываются длина, сложность, история и минимальный срок между сменами. Выберите другой пароль или уточните правила у поддержки."),
            5 => (false, "Смена пароля не разрешена", "У учётной записи может отсутствовать право смены пароля либо операция ограничена политикой домена."),
            1909 => (false, "Учётная запись заблокирована", "Сначала необходимо снять блокировку. Обратитесь в поддержку."),
            1331 => (false, "Учётная запись отключена", "Для восстановления доступа обратитесь в поддержку."),
            1317 or 2221 => (false, "Пользователь не найден", "Проверьте домен и короткое имя пользователя (sAMAccountName)."),
            53 or 64 or 121 or 1231 or 1355 or 1460 or 1722 or 1727 or 2103 or 2453 =>
                (false, "Нет связи со службой смены пароля", "Проверьте VPN и доступность контроллера по SMB/RPC. Доступность LDAP сама по себе недостаточна."),
            _ => (false, "Не удалось подтвердить смену пароля",
                "Скопируйте код ошибки для поддержки. Если связь прервалась, пароль мог измениться: уточните состояние перед повторной сменой.")
        };
        return new PasswordChangeResult(success, title, message, $"NET_API_STATUS {code}");
    }
}
