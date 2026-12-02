using System.Threading.Tasks;
using ADAccess.Models;

namespace ADAccess.Services;

public interface IDirectoryService
{
    Task<CredentialResult> CheckCredentialsAsync(ConnectionSettings settings, string password);
    Task<PasswordChangeResult> ChangePasswordAsync(ConnectionSettings settings, string currentPassword, string newPassword);
    Task<NetworkResult> CheckNetworkAsync(ConnectionSettings settings);
}
