// SPDX-License-Identifier: LicenseRef-Commercial
// Copyright (c) 2026 a-51-50. All rights reserved. Commercial Enterprise module — see LICENSE-COMMERCIAL.md.
using Microsoft.Data.Sqlite;

namespace Ironshroud.Fleet;

public sealed record FleetHeartbeatRequest(
    string NodeId,
    string Hostname,
    string Os,
    string Version,
    string Organization,
    bool FirewallOn,
    bool PrivacyOn,
    bool ThreatBlockOn,
    bool DlpOn,
    int Blocks24h);

public sealed record FleetNodeRecord(
    string NodeId,
    string Hostname,
    string Os,
    string Version,
    string Organization,
    bool FirewallOn,
    bool PrivacyOn,
    bool ThreatBlockOn,
    bool DlpOn,
    int Blocks24h,
    string LastSeenUtc,
    string ComplianceStatus);

/// <summary>
/// Lightweight SQLite (WAL) store for the self-hosted IronShroud Fleet Console.
/// Stores strictly endpoint health metadata — never prompts, secrets, or user PII.
/// </summary>
public sealed class FleetStore : IDisposable
{
    private readonly SqliteConnection _connection;
    private readonly object _gate = new();

    public FleetStore(string dbPath)
    {
        var dir = Path.GetDirectoryName(Path.GetFullPath(dbPath));
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        _connection = new SqliteConnection($"Data Source={dbPath};Mode=ReadWriteCreate;Cache=Shared");
        _connection.Open();
        InitializeSchema();
    }

    private void InitializeSchema()
    {
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = """
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            CREATE TABLE IF NOT EXISTS fleet_nodes (
                node_id TEXT PRIMARY KEY,
                hostname TEXT NOT NULL,
                os TEXT NOT NULL,
                version TEXT NOT NULL,
                organization TEXT NOT NULL,
                firewall_on INTEGER NOT NULL,
                privacy_on INTEGER NOT NULL,
                threat_block_on INTEGER NOT NULL,
                dlp_on INTEGER NOT NULL,
                blocks_24h INTEGER NOT NULL,
                last_seen_utc TEXT NOT NULL
            );
            """;
        cmd.ExecuteNonQuery();
    }

    public void UpsertHeartbeat(FleetHeartbeatRequest hb, DateTimeOffset utcNow)
    {
        lock (_gate)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                INSERT INTO fleet_nodes (
                    node_id, hostname, os, version, organization,
                    firewall_on, privacy_on, threat_block_on, dlp_on, blocks_24h, last_seen_utc
                ) VALUES (
                    $id, $host, $os, $ver, $org,
                    $fw, $priv, $threat, $dlp, $blocks, $seen
                )
                ON CONFLICT(node_id) DO UPDATE SET
                    hostname = excluded.hostname,
                    os = excluded.os,
                    version = excluded.version,
                    organization = excluded.organization,
                    firewall_on = excluded.firewall_on,
                    privacy_on = excluded.privacy_on,
                    threat_block_on = excluded.threat_block_on,
                    dlp_on = excluded.dlp_on,
                    blocks_24h = excluded.blocks_24h,
                    last_seen_utc = excluded.last_seen_utc;
                """;
            cmd.Parameters.AddWithValue("$id", Sanitize(hb.NodeId, 64));
            cmd.Parameters.AddWithValue("$host", Sanitize(hb.Hostname, 128));
            cmd.Parameters.AddWithValue("$os", Sanitize(hb.Os, 64));
            cmd.Parameters.AddWithValue("$ver", Sanitize(hb.Version, 32));
            cmd.Parameters.AddWithValue("$org", Sanitize(hb.Organization, 128));
            cmd.Parameters.AddWithValue("$fw", hb.FirewallOn ? 1 : 0);
            cmd.Parameters.AddWithValue("$priv", hb.PrivacyOn ? 1 : 0);
            cmd.Parameters.AddWithValue("$threat", hb.ThreatBlockOn ? 1 : 0);
            cmd.Parameters.AddWithValue("$dlp", hb.DlpOn ? 1 : 0);
            cmd.Parameters.AddWithValue("$blocks", Math.Max(0, hb.Blocks24h));
            cmd.Parameters.AddWithValue("$seen", utcNow.ToUniversalTime().ToString("O"));
            cmd.ExecuteNonQuery();
        }
    }

    public IReadOnlyList<FleetNodeRecord> ListNodes(DateTimeOffset utcNow, TimeSpan? offlineThreshold = null)
    {
        var threshold = offlineThreshold ?? TimeSpan.FromMinutes(5);
        var list = new List<FleetNodeRecord>();
        lock (_gate)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = """
                SELECT node_id, hostname, os, version, organization,
                       firewall_on, privacy_on, threat_block_on, dlp_on, blocks_24h, last_seen_utc
                FROM fleet_nodes
                ORDER BY last_seen_utc DESC;
                """;
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                var fw = reader.GetInt32(5) != 0;
                var priv = reader.GetInt32(6) != 0;
                var threat = reader.GetInt32(7) != 0;
                var dlp = reader.GetInt32(8) != 0;
                var seenStr = reader.GetString(10);
                var isOffline = !DateTimeOffset.TryParse(seenStr, out var seen) || (utcNow - seen) > threshold;
                var status = isOffline
                    ? "offline"
                    : (fw && priv && threat ? "compliant" : "degraded");

                list.Add(new FleetNodeRecord(
                    reader.GetString(0),
                    reader.GetString(1),
                    reader.GetString(2),
                    reader.GetString(3),
                    reader.GetString(4),
                    fw,
                    priv,
                    threat,
                    dlp,
                    reader.GetInt32(9),
                    seenStr,
                    status));
            }
        }

        return list;
    }

    private static string Sanitize(string? value, int maxLen)
    {
        if (string.IsNullOrWhiteSpace(value)) return "unknown";
        var trimmed = value.Trim();
        return trimmed.Length <= maxLen ? trimmed : trimmed[..maxLen];
    }

    public void Dispose() => _connection.Dispose();
}
