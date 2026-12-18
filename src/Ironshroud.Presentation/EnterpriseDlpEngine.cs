// SPDX-License-Identifier: LicenseRef-Commercial
// Copyright (c) 2026 a-51-50. All rights reserved. Commercial Enterprise module — see LICENSE-COMMERCIAL.md.
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Ironshroud.Core;

namespace Ironshroud.Presentation;

public sealed record CustomDlpRule(
    string Name,
    string Severity,
    Regex Pattern);

public sealed record EnterpriseDlpScanResult(
    string ProcessedText,
    int RedactedCount,
    IReadOnlyList<string> Findings);

/// <summary>
/// Enterprise DLP &amp; SIEM engine for Ironshroud AI Security Gateway (requires valid signed IronshroudLicenseInfo):
/// 1. PII / GDPR / HIPAA detection &amp; redaction (Luhn-validated payment cards, IBAN, US SSN, personal emails).
/// 2. Custom organization DLP rules loaded from JSON policy packs (250 ms ReDoS timeout).
/// 3. Secret-free structured JSON SIEM webhook emitter (Microsoft Sentinel, Splunk, Datadog, Teams/Slack).
/// </summary>
public static class EnterpriseDlpEngine
{
    public const int MaxCustomRules = 64;
    private const long TotalCustomRulesBudgetMs = 250;
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(250);
    private static readonly TimeSpan SiemRequestTimeout = TimeSpan.FromSeconds(5);
    private static readonly SemaphoreSlim SiemConcurrencyGate = new(16, 16);

    private static readonly Regex JsonUnicodeEscapeRegex = new(
        @"\\u([0-9A-Fa-f]{4})",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex CardCandidateRegex = new(
        @"\b(?:\d[\s._-]*?){13,19}\b",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex IbanRegex = new(
        @"\b[A-Za-z]{2}\d{2}(?:[\s._-]?[A-Za-z0-9]{2,4}){3,8}\b",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex UsSsnRegex = new(
        @"\b(?!000|666|9\d{2})\d{3}[ \t.-](?!00)\d{2}[ \t.-](?!0000)\d{4}\b",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex EmailRegex = new(
        @"(?:""[\p{L}\p{N}._%+\- ]{1,64}""|\b[\p{L}\p{N}._%+\-]{1,64})@[\p{L}\p{N}-]+(?:\.[\p{L}\p{N}-]+)*\.[\p{L}]{2,}\b",
        RegexOptions.Compiled,
        RegexTimeout);

    public static bool PassesLuhnCheck(string candidate)
    {
        var digits = new List<int>(20);
        foreach (var ch in candidate)
        {
            if (ch >= '0' && ch <= '9')
            {
                digits.Add(ch - '0');
            }
        }

        if (digits.Count < 13 || digits.Count > 19)
        {
            return false;
        }

        var sum = 0;
        var alt = false;
        for (var i = digits.Count - 1; i >= 0; i--)
        {
            var d = digits[i];
            if (alt)
            {
                d *= 2;
                if (d > 9) d -= 9;
            }
            sum += d;
            alt = !alt;
        }

        return sum % 10 == 0;
    }

    /// <summary>
    /// Validates an IBAN candidate using ISO 7064 Mod-97-10 checksum after stripping spaces/hyphens.
    /// Eliminates false positives while supporting both compact and spaced IBAN formats (K89).
    /// </summary>
    public static bool PassesIbanMod97Check(string candidate)
    {
        if (string.IsNullOrWhiteSpace(candidate))
        {
            return false;
        }

        var compact = new StringBuilder(candidate.Length);
        foreach (var rawCh in candidate)
        {
            if (char.IsWhiteSpace(rawCh) || rawCh == '-' || rawCh == '.' || rawCh == '_')
            {
                continue;
            }
            var ch = char.ToUpperInvariant(rawCh);
            if ((ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9'))
            {
                compact.Append(ch);
            }
            else
            {
                return false;
            }
        }

        if (compact.Length < 15 || compact.Length > 34)
        {
            return false;
        }

        if (compact[0] < 'A' || compact[0] > 'Z' || compact[1] < 'A' || compact[1] > 'Z' ||
            compact[2] < '0' || compact[2] > '9' || compact[3] < '0' || compact[3] > '9')
        {
            return false;
        }

        var rearranged = compact.ToString(4, compact.Length - 4) + compact.ToString(0, 4);
        var remainder = 0;
        foreach (var ch in rearranged)
        {
            if (ch >= '0' && ch <= '9')
            {
                remainder = (remainder * 10 + (ch - '0')) % 97;
            }
            else
            {
                var val = ch - 'A' + 10;
                remainder = (remainder * 100 + val) % 97;
            }
        }

        return remainder == 1;
    }

    public static IReadOnlyList<CustomDlpRule> LoadCustomRulesFromFile(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
        {
            return Array.Empty<CustomDlpRule>();
        }

        var json = File.ReadAllText(filePath, Encoding.UTF8);
        return ParseCustomRulesJson(json);
    }

    public static IReadOnlyList<CustomDlpRule> ParseCustomRulesJson(string json)
    {
        var rules = new List<CustomDlpRule>();
        if (string.IsNullOrWhiteSpace(json))
        {
            return rules;
        }

        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(json);
        }
        catch (JsonException)
        {
            // K89: Malformed --dlp-rules JSON must degrade gracefully without crashing gateway startup.
            return rules;
        }

        using (doc)
        {
            if (!doc.RootElement.TryGetProperty("rules", out var arr) || arr.ValueKind != JsonValueKind.Array)
            {
                return rules;
            }

            foreach (var item in arr.EnumerateArray())
            {
                if (rules.Count >= MaxCustomRules)
                {
                    break;
                }
                if (item.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                // K100: Guard against non-string JSON types (e.g. "name": 123) without throwing.
                var rawName = item.TryGetProperty("name", out var nEl) && nEl.ValueKind == JsonValueKind.String
                    ? nEl.GetString()
                    : null;
                var pattern = item.TryGetProperty("pattern", out var pEl) && pEl.ValueKind == JsonValueKind.String
                    ? pEl.GetString()
                    : null;
                var severity = item.TryGetProperty("severity", out var sEl) && sEl.ValueKind == JsonValueKind.String
                    ? (sEl.GetString() ?? "high")
                    : "high";
                var name = SanitizeRuleName(rawName);
                if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(pattern))
                {
                    continue;
                }

                try
                {
                    // K93: Prefer linear-time NonBacktracking regex to neutralize ReDoS; fall back to
                    // timeout-bounded Compiled only if the pattern uses lookarounds unsupported by NonBacktracking.
                    Regex regex;
                    try
                    {
                        regex = new Regex(pattern, RegexOptions.NonBacktracking, RegexTimeout);
                    }
                    catch (NotSupportedException)
                    {
                        regex = new Regex(pattern, RegexOptions.Compiled, RegexTimeout);
                    }
                    rules.Add(new CustomDlpRule(name, severity.Trim(), regex));
                }
                catch
                {
                    // Skip invalid regex rules without crashing gateway startup.
                }
            }
        }

        return rules;
    }

    public static EnterpriseDlpScanResult Inspect(
        string text,
        bool enablePiiDlp,
        IReadOnlyList<CustomDlpRule>? customRules,
        bool redact)
    {
        var findings = new List<string>();
        var processed = text ?? string.Empty;
        var redacted = 0;

        if (string.IsNullOrEmpty(processed))
        {
            return new EnterpriseDlpScanResult(processed, 0, findings);
        }

        // K91/K92: Normalize JSON \uXXXX escapes, NFKC, and zero-width characters so obfuscated
        // PII/custom tokens cannot bypass Enterprise DLP or redaction.
        var normalized = NormalizeForDetection(processed);
        var scanNormalized = !string.Equals(normalized, processed, StringComparison.Ordinal);

        if (enablePiiDlp)
        {
            // 1. Luhn-validated payment card numbers (Visa/Mastercard/Amex/etc.)
            var cardMatches = 0;
            processed = CardCandidateRegex.Replace(processed, m =>
            {
                if (!PassesLuhnCheck(m.Value))
                {
                    return m.Value;
                }

                cardMatches++;
                if (redact)
                {
                    redacted++;
                    return "[IRONSHROUD-REDACTED:PAYMENT-CARD]";
                }
                return m.Value;
            });
            if (cardMatches == 0 && scanNormalized)
            {
                foreach (Match m in CardCandidateRegex.Matches(normalized))
                {
                    if (PassesLuhnCheck(m.Value)) cardMatches++;
                }
                if (cardMatches > 0 && redact)
                {
                    processed = CardCandidateRegex.Replace(normalized, m => PassesLuhnCheck(m.Value) ? "[IRONSHROUD-REDACTED:PAYMENT-CARD]" : m.Value);
                    redacted += cardMatches;
                }
            }
            if (cardMatches > 0)
            {
                findings.Add($"Enterprise PII-DLP: Payment Card number ({cardMatches} match(es), Luhn-verified)");
            }

            // 2. IBAN account numbers (compact & spaced, case-insensitive, ISO 7064 mod-97 verified)
            var ibanMatches = 0;
            processed = IbanRegex.Replace(processed, m =>
            {
                if (!PassesIbanMod97Check(m.Value))
                {
                    return m.Value;
                }

                ibanMatches++;
                if (redact)
                {
                    redacted++;
                    return "[IRONSHROUD-REDACTED:IBAN]";
                }
                return m.Value;
            });
            if (ibanMatches == 0 && scanNormalized)
            {
                foreach (Match m in IbanRegex.Matches(normalized))
                {
                    if (PassesIbanMod97Check(m.Value)) ibanMatches++;
                }
                if (ibanMatches > 0 && redact)
                {
                    processed = IbanRegex.Replace(normalized, m => PassesIbanMod97Check(m.Value) ? "[IRONSHROUD-REDACTED:IBAN]" : m.Value);
                    redacted += ibanMatches;
                }
            }
            if (ibanMatches > 0)
            {
                findings.Add($"Enterprise PII-DLP: IBAN account number ({ibanMatches} match(es), mod-97 verified)");
            }

            // 3. US SSN (hyphenated or spaced)
            var ssnMatches = 0;
            processed = UsSsnRegex.Replace(processed, m =>
            {
                ssnMatches++;
                if (redact)
                {
                    redacted++;
                    return "[IRONSHROUD-REDACTED:US-SSN]";
                }
                return m.Value;
            });
            if (ssnMatches == 0 && scanNormalized)
            {
                ssnMatches = UsSsnRegex.Count(normalized);
                if (ssnMatches > 0 && redact)
                {
                    processed = UsSsnRegex.Replace(normalized, "[IRONSHROUD-REDACTED:US-SSN]");
                    redacted += ssnMatches;
                }
            }
            if (ssnMatches > 0)
            {
                findings.Add($"Enterprise PII-DLP: US SSN ({ssnMatches} match(es))");
            }

            // 4. Personal email addresses (GDPR/HIPAA PII, including 1-char local part)
            var emailMatches = 0;
            processed = EmailRegex.Replace(processed, m =>
            {
                emailMatches++;
                if (redact)
                {
                    redacted++;
                    return "[IRONSHROUD-REDACTED:EMAIL]";
                }
                return m.Value;
            });
            if (emailMatches == 0 && scanNormalized)
            {
                emailMatches = EmailRegex.Count(normalized);
                if (emailMatches > 0 && redact)
                {
                    processed = EmailRegex.Replace(normalized, "[IRONSHROUD-REDACTED:EMAIL]");
                    redacted += emailMatches;
                }
            }
            if (emailMatches > 0)
            {
                findings.Add($"Enterprise PII-DLP: Email address ({emailMatches} match(es))");
            }
        }

        if (customRules is not null && customRules.Count > 0)
        {
            var customBudget = Stopwatch.StartNew();
            var limit = Math.Min(customRules.Count, MaxCustomRules);
            for (var i = 0; i < limit; i++)
            {
                var rule = customRules[i];
                if (customBudget.ElapsedMilliseconds >= TotalCustomRulesBudgetMs)
                {
                    // K104: Shared wall-clock budget across all custom DLP rules prevents rule-count CPU amplification (fail-closed).
                    findings.Add("Enterprise Custom DLP: total evaluation budget exceeded (blocked fail-closed)");
                    break;
                }

                var ruleMatches = 0;
                var timedOut = false;
                var safeToken = SanitizeRuleName(rule.Name);
                if (string.IsNullOrEmpty(safeToken)) safeToken = $"RULE_{i + 1}";
                try
                {
                    processed = rule.Pattern.Replace(processed, m =>
                    {
                        ruleMatches++;
                        if (redact)
                        {
                            redacted++;
                            return $"[IRONSHROUD-REDACTED:{safeToken.ToUpperInvariant()}]";
                        }
                        return m.Value;
                    });
                    if (ruleMatches == 0 && scanNormalized)
                    {
                        ruleMatches = rule.Pattern.Count(normalized);
                        if (ruleMatches > 0 && redact)
                        {
                            processed = rule.Pattern.Replace(normalized, $"[IRONSHROUD-REDACTED:{safeToken.ToUpperInvariant()}]");
                            redacted += ruleMatches;
                        }
                    }
                }
                catch (RegexMatchTimeoutException)
                {
                    // K93: Fail-closed on custom regex timeout instead of silently skipping the rule.
                    timedOut = true;
                }

                if (timedOut)
                {
                    findings.Add($"Enterprise Custom DLP [{safeToken}]: evaluation timeout (blocked fail-closed)");
                }
                else if (ruleMatches > 0)
                {
                    findings.Add($"Enterprise Custom DLP [{safeToken}]: {ruleMatches} match(es)");
                }
            }
        }

        return new EnterpriseDlpScanResult(processed, redacted, findings);
    }

    private static string SanitizeRuleName(string? rawName)
    {
        if (string.IsNullOrWhiteSpace(rawName))
        {
            return string.Empty;
        }

        // K94/K103: Allow strictly JSON-safe & log-safe identifier chars [A-Za-z0-9_.-], max 32 chars.
        var sb = new StringBuilder(Math.Min(rawName.Length, 32));
        foreach (var ch in rawName.Trim())
        {
            if (sb.Length >= 32) break;
            if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')
                || ch == '_' || ch == '-' || ch == '.')
            {
                sb.Append(ch);
            }
        }
        return sb.ToString();
    }

    private static string NormalizeForDetection(string input)
    {
        var decoded = input;
        if (decoded.Contains(@"\/", StringComparison.Ordinal))
        {
            decoded = decoded.Replace(@"\/", "/", StringComparison.Ordinal);
        }

        if (decoded.Contains("\\u", StringComparison.Ordinal))
        {
            decoded = JsonUnicodeEscapeRegex.Replace(decoded, m =>
            {
                if (int.TryParse(m.Groups[1].Value, System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture, out var code))
                {
                    return ((char)code).ToString();
                }
                return m.Value;
            });
        }

        // K102: Decode application/x-www-form-urlencoded (%XX and +) so percent/plus-encoded PII cannot bypass DLP.
        if (decoded.Contains('%', StringComparison.Ordinal) || decoded.Contains('+', StringComparison.Ordinal))
        {
            var urlDecoded = WebUtility.UrlDecode(decoded);
            if (!string.IsNullOrEmpty(urlDecoded))
            {
                decoded = urlDecoded;
            }
        }

        // K112: Apply NFKC first (fullwidth digits/letters -> ASCII), strip zero-width/format chars,
        // map Unicode spaces (NBSP/NNBSP/thin/ideographic) to ' ' and Unicode dashes (en-dash/em-dash/minus) to '-'.
        var nfkc = decoded.Normalize(NormalizationForm.FormKC);
        var sb = new StringBuilder(nfkc.Length);
        foreach (var ch in nfkc)
        {
            if (ch is '\u200B' or '\u200C' or '\u200D' or '\u200E' or '\u200F' or '\u2060' or '\uFEFF' or '\u00AD')
            {
                continue;
            }

            if (ch == '\u00A0' || (char.IsWhiteSpace(ch) && ch != '\n' && ch != '\r' && ch != '\t'))
            {
                sb.Append(' ');
                continue;
            }

            if (ch is >= '\u2010' and <= '\u2015' || ch == '\u2212' || ch == '\uFE58')
            {
                sb.Append('-');
                continue;
            }

            sb.Append(ch);
        }

        return sb.ToString();
    }

    public static async Task TryEmitSiemEventAsync(
        HttpClient http,
        Uri webhookUri,
        IronshroudLicenseInfo license,
        string direction,
        string action,
        string path,
        int secretsRedacted,
        IReadOnlyList<string> findings)
    {
        if (!license.HasFeature("siem-export") || ThreatBridgeModeStore.IsStrictOfflineActive())
        {
            return;
        }

        if (!string.Equals(webhookUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) &&
            !webhookUri.IsLoopback)
        {
            return;
        }

        // K96: Bounded concurrency prevents slow/hanging SIEM collectors from exhausting sockets or RAM.
        if (!await SiemConcurrencyGate.WaitAsync(0).ConfigureAwait(false))
        {
            return;
        }

        try
        {
            // K97: Never leak raw query strings (which may carry PII or prompts) to external SIEM telemetry.
            var rawPath = path ?? "/";
            var qIdx = rawPath.IndexOf('?');
            var safePath = qIdx >= 0 ? rawPath[..qIdx] : rawPath;

            var payload = JsonSerializer.Serialize(new
            {
                schema = "ironshroud.siem.event.v1",
                timestamp_utc = DateTimeOffset.UtcNow.ToString("O"),
                service = "ironshroud-ai-gateway",
                organization = license.Organization,
                tier = license.Tier,
                direction,
                action,
                path = safePath,
                secrets_redacted = secretsRedacted,
                findings,
            });
            using var content = new StringContent(payload, Encoding.UTF8, "application/json");
            using var cts = new CancellationTokenSource(SiemRequestTimeout);
            using var resp = await http.PostAsync(webhookUri, content, cts.Token).ConfigureAwait(false);
        }
        catch
        {
            // Never disrupt live AI traffic on transient SIEM webhook failures.
        }
        finally
        {
            SiemConcurrencyGate.Release();
        }
    }
}
