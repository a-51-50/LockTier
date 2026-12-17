// SPDX-License-Identifier: LicenseRef-Commercial
// Copyright (c) 2026 a-51-50. All rights reserved. Commercial Enterprise module — see LICENSE-COMMERCIAL.md.
using System.IO;
using System.Text.Json;

namespace Ironshroud.Core;

/// <summary>
/// Machine-wide Enterprise MDM / GPO policy loaded from <c>%ProgramData%\Ironshroud\managed-policy.json</c>
/// (Windows) or <c>/etc/ironshroud/managed-policy.json</c> (macOS/Linux).
/// Activates strictly when a cryptographically verified Enterprise license with the
/// <c>managed-policy</c> feature is present (fail-closed in Community mode).
/// </summary>
public sealed record EnterpriseManagedPolicy
{
    public bool IsEnforced { get; init; }
    public bool LockProtectionOn { get; init; }
    public bool LockPrivacyShieldOn { get; init; }
    public bool ForceStrictOffline { get; init; }
    public bool EnforceCircuitBreaker { get; init; }
    public int CircuitBreakerMaxDenials { get; init; } = 5;
    public bool ForceOutboundPiiDlp { get; init; }
    public bool ForceInboundPiiDlp { get; init; }
    public bool RequireGatewayAuth { get; init; }
    public string? AllowedRelayHost { get; init; }
    public string? FleetEndpoint { get; init; }
    public string? FleetToken { get; init; }
    public string StatusMessage { get; init; } = "No Enterprise managed policy active.";

    public static EnterpriseManagedPolicy Inactive(string reason = "No Enterprise managed policy active.") =>
        new() { IsEnforced = false, StatusMessage = reason };

    public static string DefaultPolicyPath() =>
        OperatingSystem.IsWindows()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Ironshroud", "managed-policy.json")
            : "/etc/ironshroud/managed-policy.json";

    public static EnterpriseManagedPolicy Load(IronshroudLicenseInfo license, string? policyPath = null)
    {
        ArgumentNullException.ThrowIfNull(license);
        if (!license.HasFeature("managed-policy"))
        {
            return Inactive("Managed policy requires a valid Enterprise license with the 'managed-policy' feature.");
        }

        var path = string.IsNullOrWhiteSpace(policyPath) ? DefaultPolicyPath() : policyPath;
        try
        {
            if (!File.Exists(path))
            {
                return Inactive($"Enterprise license active for {license.Organization}; no managed-policy.json deployed.");
            }

            // Reject symlinks/reparse points so a non-admin cannot redirect machine policy.
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            {
                return Inactive("Managed policy file rejected (reparse point / symlink).");
            }

            var info = new FileInfo(path);
            if (info.Length == 0 || info.Length > 64 * 1024)
            {
                return Inactive("Managed policy file rejected (empty or exceeds 64 KB limit).");
            }

            using var doc = JsonDocument.Parse(File.ReadAllText(path));
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return Inactive("Managed policy JSON must be an object.");
            }

            var maxDenials = ReadInt(root, "circuitBreakerMaxDenials", 5);
            if (maxDenials < 1 || maxDenials > 100)
            {
                maxDenials = 5;
            }

            var allowedRelayHost = ReadString(root, "allowedRelayHost");
            if (!string.IsNullOrWhiteSpace(allowedRelayHost) &&
                (allowedRelayHost.Contains("://", StringComparison.Ordinal) ||
                 allowedRelayHost.Contains('/', StringComparison.Ordinal) ||
                 allowedRelayHost.Any(char.IsWhiteSpace)))
            {
                allowedRelayHost = null;
            }

            var fleetEndpoint = ReadString(root, "fleetEndpoint");
            if (!string.IsNullOrWhiteSpace(fleetEndpoint))
            {
                if (!Uri.TryCreate(fleetEndpoint, UriKind.Absolute, out var fUri) ||
                    !(string.Equals(fUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
                      (string.Equals(fUri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) && fUri.IsLoopback)))
                {
                    fleetEndpoint = null;
                }
            }

            var fleetToken = ReadString(root, "fleetToken");

            return new EnterpriseManagedPolicy
            {
                IsEnforced = true,
                LockProtectionOn = ReadBool(root, "lockProtectionOn"),
                LockPrivacyShieldOn = ReadBool(root, "lockPrivacyShieldOn"),
                ForceStrictOffline = ReadBool(root, "forceStrictOffline"),
                EnforceCircuitBreaker = ReadBool(root, "enforceCircuitBreaker"),
                CircuitBreakerMaxDenials = maxDenials,
                ForceOutboundPiiDlp = ReadBool(root, "forceOutboundPiiDlp"),
                ForceInboundPiiDlp = ReadBool(root, "forceInboundPiiDlp"),
                RequireGatewayAuth = ReadBool(root, "requireGatewayAuth"),
                AllowedRelayHost = allowedRelayHost,
                FleetEndpoint = fleetEndpoint,
                FleetToken = fleetToken,
                StatusMessage = $"Enterprise managed policy enforced for {license.Organization}.",
            };
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return Inactive($"Managed policy could not be loaded: {ex.Message}");
        }
    }

    private static bool ReadBool(JsonElement root, string name) =>
        TryGetPropertyIgnoreCase(root, name, out var el) && el.ValueKind == JsonValueKind.True;

    private static int ReadInt(JsonElement root, string name, int fallback) =>
        TryGetPropertyIgnoreCase(root, name, out var el) && el.TryGetInt32(out var value) ? value : fallback;

    private static string? ReadString(JsonElement root, string name) =>
        TryGetPropertyIgnoreCase(root, name, out var el) && el.ValueKind == JsonValueKind.String
            ? el.GetString()?.Trim()
            : null;

    private static bool TryGetPropertyIgnoreCase(JsonElement root, string name, out JsonElement value)
    {
        foreach (var prop in root.EnumerateObject())
        {
            if (string.Equals(prop.Name, name, StringComparison.OrdinalIgnoreCase))
            {
                value = prop.Value;
                return true;
            }
        }

        value = default;
        return false;
    }
}
