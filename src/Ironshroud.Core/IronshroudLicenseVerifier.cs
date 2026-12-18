// SPDX-License-Identifier: LicenseRef-Commercial
// Copyright (c) 2026 a-51-50. All rights reserved. Commercial Enterprise module — see LICENSE-COMMERCIAL.md.
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Ironshroud.Core;

public sealed record IronshroudLicenseInfo(
    bool IsValid,
    string Organization,
    string Tier,
    int Seats,
    DateTimeOffset ExpiresUtc,
    IReadOnlyCollection<string> Features,
    string StatusMessage,
    string LicenseId = "")
{
    public bool HasFeature(string feature)
    {
        if (!IsValid) return false;
        return Features.Contains(feature, StringComparer.OrdinalIgnoreCase)
            || Features.Contains("*", StringComparer.OrdinalIgnoreCase);
    }

    public static IronshroudLicenseInfo Community(string reason = "Community (GPL-3.0) — no Enterprise license key supplied.") =>
        new(false, "Community", "community", 1, DateTimeOffset.MinValue, Array.Empty<string>(), reason, string.Empty);
}

/// <summary>
/// Offline, zero-phone-home ECDSA P-256 license verifier for Ironshroud Pro &amp; Enterprise.
/// License format: <c>islic1.&lt;base64url-json-payload&gt;.&lt;base64url-der-ecdsa-sha256-signature&gt;</c>.
/// Verifies signature, expiry, not-before, tier/seat bounds, and offline revocation strictly locally
/// against the pinned ECDSA P-256 public key — zero outbound telemetry or license phone-home.
/// </summary>
public static class IronshroudLicenseVerifier
{
    public const int MaxLicenseKeyLength = 8192;

    public const string PinnedEnterprisePublicKeySpkiBase64 =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE44+C3CUc5ou9u2EKkuJVxo1LQbBDUZGg5T68ezlY3yedTSfzeheufMBMSdDnf1kkTho9s2XL7VGp1FBacRXHOw==";

    private static readonly TimeSpan ClockSkewAllowance = TimeSpan.FromMinutes(5);

    private static readonly HashSet<string> AllowedTiers = new(StringComparer.OrdinalIgnoreCase)
    {
        "pro",
        "enterprise",
    };

    /// <summary>
    /// Offline revocation list (CRL) of revoked <c>license_id</c> values.
    /// Allows revoking leaked or chargebacked keys in future releases with zero phone-home.
    /// </summary>
    public static readonly IReadOnlySet<string> RevokedLicenseIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Resolves a license key from (1) explicit argument, (2) <c>IRONSHROUD_LICENSE_KEY</c> env var,
    /// (3) machine-wide MDM/GPO <c>%ProgramData%\Ironshroud\license.key</c> (or <c>/etc/ironshroud/license.key</c>),
    /// or (4) per-user <c>%LocalAppData%\Ironshroud\license.key</c>, and verifies it strictly offline.
    /// </summary>
    public static IronshroudLicenseInfo LoadFromMachineOrEnvironment(
        string? explicitKey = null,
        DateTimeOffset? utcNow = null)
    {
        if (!string.IsNullOrWhiteSpace(explicitKey))
        {
            return Verify(explicitKey, utcNow);
        }

        var envKey = Environment.GetEnvironmentVariable("IRONSHROUD_LICENSE_KEY");
        if (!string.IsNullOrWhiteSpace(envKey))
        {
            return Verify(envKey, utcNow);
        }

        foreach (var candidatePath in EnumerateLicenseKeyPaths())
        {
            var raw = TryReadSafeLicenseFile(candidatePath);
            if (!string.IsNullOrWhiteSpace(raw))
            {
                return Verify(raw, utcNow);
            }
        }

        return IronshroudLicenseInfo.Community();
    }

    public static string DefaultMachineLicensePath() =>
        OperatingSystem.IsWindows()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Ironshroud", "license.key")
            : "/etc/ironshroud/license.key";

    /// <summary>
    /// Public production verification entrypoint — always verifies strictly against the compiled
    /// <see cref="PinnedEnterprisePublicKeySpkiBase64"/> (never accepts caller-supplied public keys).
    /// </summary>
    public static IronshroudLicenseInfo Verify(
        string? rawKey,
        DateTimeOffset? utcNow = null) =>
        VerifyCore(rawKey, utcNow, PinnedEnterprisePublicKeySpkiBase64, RevokedLicenseIds);

    internal static IronshroudLicenseInfo VerifyForTesting(
        string? rawKey,
        DateTimeOffset? utcNow = null,
        string? overridePublicKeySpkiBase64 = null,
        IReadOnlySet<string>? overrideRevokedIds = null) =>
        VerifyCore(
            rawKey,
            utcNow,
            string.IsNullOrWhiteSpace(overridePublicKeySpkiBase64)
                ? PinnedEnterprisePublicKeySpkiBase64
                : overridePublicKeySpkiBase64,
            overrideRevokedIds ?? RevokedLicenseIds);

    private static IronshroudLicenseInfo VerifyCore(
        string? rawKey,
        DateTimeOffset? utcNow,
        string pubB64,
        IReadOnlySet<string> revokedIds)
    {
        if (string.IsNullOrWhiteSpace(rawKey))
        {
            return IronshroudLicenseInfo.Community();
        }

        var trimmed = rawKey.Trim();
        if (trimmed.Length > MaxLicenseKeyLength)
        {
            return IronshroudLicenseInfo.Community("License key exceeds maximum permitted length.");
        }

        var parts = trimmed.Split('.');
        if (parts.Length != 3 || !string.Equals(parts[0], "islic1", StringComparison.Ordinal))
        {
            return IronshroudLicenseInfo.Community("Invalid license format (expected islic1.<payload>.<signature>).");
        }

        byte[] payloadBytes;
        byte[] sigDerBytes;
        try
        {
            payloadBytes = Base64UrlDecode(parts[1]);
            sigDerBytes = Base64UrlDecode(parts[2]);
        }
        catch
        {
            return IronshroudLicenseInfo.Community("License key contains invalid base64url encoding.");
        }

        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(pubB64), out _);
            var sigOk = ecdsa.VerifyData(
                payloadBytes,
                sigDerBytes,
                HashAlgorithmName.SHA256,
                DSASignatureFormat.Rfc3279DerSequence);

            if (!sigOk)
            {
                return IronshroudLicenseInfo.Community("License signature verification failed (invalid or tampered key).");
            }
        }
        catch
        {
            return IronshroudLicenseInfo.Community("License signature verification error.");
        }

        try
        {
            using var doc = JsonDocument.Parse(payloadBytes);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return IronshroudLicenseInfo.Community("License payload must be a JSON object.");
            }

            var licenseId = root.TryGetProperty("license_id", out var idEl) ? (idEl.GetString() ?? string.Empty).Trim() : string.Empty;
            var org = root.TryGetProperty("org", out var orgEl) ? (orgEl.GetString() ?? string.Empty).Trim() : string.Empty;
            if (ContainsControlChars(licenseId) || ContainsControlChars(org))
            {
                return IronshroudLicenseInfo.Community("License payload contains invalid control characters.");
            }
            if (string.IsNullOrWhiteSpace(org))
            {
                org = "Unknown Org";
            }

            if (!string.IsNullOrWhiteSpace(licenseId) && revokedIds.Contains(licenseId))
            {
                return new IronshroudLicenseInfo(
                    false,
                    org,
                    "revoked",
                    0,
                    DateTimeOffset.MinValue,
                    Array.Empty<string>(),
                    $"License '{licenseId}' for '{org}' has been revoked.",
                    licenseId);
            }

            var tier = root.TryGetProperty("tier", out var tierEl) ? (tierEl.GetString() ?? string.Empty).Trim().ToLowerInvariant() : string.Empty;
            if (ContainsControlChars(tier) || !AllowedTiers.Contains(tier))
            {
                return IronshroudLicenseInfo.Community("License payload contains unsupported or invalid tier.");
            }

            var seats = root.TryGetProperty("seats", out var seatsEl) && seatsEl.TryGetInt32(out var s) ? s : 0;
            if (seats < 1 || seats > 1_000_000)
            {
                return IronshroudLicenseInfo.Community("License payload contains invalid seat count (must be 1..1,000,000).");
            }

            var expRaw = root.TryGetProperty("expires_utc", out var expEl) ? expEl.GetString() : null;
            if (!DateTimeOffset.TryParse(expRaw, out var expiresUtc))
            {
                return IronshroudLicenseInfo.Community("License payload missing valid expires_utc.");
            }

            var now = utcNow ?? DateTimeOffset.UtcNow;
            if (root.TryGetProperty("not_before_utc", out var nbfEl) && nbfEl.ValueKind == JsonValueKind.String)
            {
                if (!DateTimeOffset.TryParse(nbfEl.GetString(), out var notBeforeUtc))
                {
                    return IronshroudLicenseInfo.Community("License payload contains invalid not_before_utc.");
                }

                if (notBeforeUtc > now + ClockSkewAllowance)
                {
                    return new IronshroudLicenseInfo(
                        false,
                        org,
                        tier,
                        seats,
                        expiresUtc,
                        Array.Empty<string>(),
                        $"License for '{org}' is not valid until {notBeforeUtc:yyyy-MM-dd} UTC.",
                        licenseId);
                }
            }

            if (expiresUtc < now)
            {
                return new IronshroudLicenseInfo(
                    false,
                    org,
                    tier,
                    seats,
                    expiresUtc,
                    Array.Empty<string>(),
                    $"License for '{org}' expired on {expiresUtc:yyyy-MM-dd} UTC.",
                    licenseId);
            }

            var features = new List<string>();
            if (root.TryGetProperty("features", out var featEl) && featEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in featEl.EnumerateArray())
                {
                    var f = item.GetString();
                    if (!string.IsNullOrWhiteSpace(f))
                    {
                        if (ContainsControlChars(f))
                        {
                            return IronshroudLicenseInfo.Community("License payload contains invalid control characters in features.");
                        }
                        features.Add(f.Trim());
                    }
                }
            }

            return new IronshroudLicenseInfo(
                true,
                org,
                tier,
                seats,
                expiresUtc,
                features,
                $"Licensed to {org} ({tier.ToUpperInvariant()}, {seats} seats/nodes, expires {expiresUtc:yyyy-MM-dd} UTC).",
                licenseId);
        }
        catch
        {
            return IronshroudLicenseInfo.Community("License payload JSON is malformed.");
        }
    }

    private static IEnumerable<string> EnumerateLicenseKeyPaths()
    {
        yield return DefaultMachineLicensePath();
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            yield return Path.Combine(localAppData, "Ironshroud", "license.key");
        }
    }

    private static string? TryReadSafeLicenseFile(string path)
    {
        try
        {
            if (!File.Exists(path))
            {
                return null;
            }

            var attrs = File.GetAttributes(path);
            if ((attrs & FileAttributes.ReparsePoint) != 0)
            {
                return null;
            }

            var info = new FileInfo(path);
            if (info.Length == 0 || info.Length > MaxLicenseKeyLength)
            {
                return null;
            }

            return File.ReadAllText(path).Trim();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static bool ContainsControlChars(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return false;
        }

        foreach (var ch in value)
        {
            if (ch < 0x20 || ch == 0x7F)
            {
                return true;
            }
        }

        return false;
    }

    private static byte[] Base64UrlDecode(string input)
    {
        var padded = input.Replace('-', '+').Replace('_', '/');
        switch (padded.Length % 4)
        {
            case 2: padded += "=="; break;
            case 3: padded += "="; break;
        }
        return Convert.FromBase64String(padded);
    }
}
