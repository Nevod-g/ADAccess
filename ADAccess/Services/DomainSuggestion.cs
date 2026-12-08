using System;

namespace ADAccess.Services;

public static class DomainSuggestion
{
    public static string Choose(string userDomain, string machineName, string dnsDomain)
    {
        // Preserve the original startup behavior: prefer the PC's DNS domain.
        dnsDomain = dnsDomain.Trim();
        if (dnsDomain.Length > 0) return dnsDomain;
        userDomain = userDomain.Trim();
        if (userDomain.Length > 0 && !string.Equals(userDomain, machineName.Trim(), StringComparison.OrdinalIgnoreCase))
            return userDomain;
        return "";
    }
}
