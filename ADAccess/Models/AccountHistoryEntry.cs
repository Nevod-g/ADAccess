namespace ADAccess.Models;

public sealed record AccountHistoryEntry(string Domain, string Username)
{
    public override string ToString() => Username;
}
