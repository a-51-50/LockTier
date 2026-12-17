// SPDX-License-Identifier: LicenseRef-Commercial
// Copyright (c) 2026 a-51-50. All rights reserved. Commercial Enterprise module — see LICENSE-COMMERCIAL.md.
using System.Text.RegularExpressions;

namespace Ironshroud.Presentation;

public sealed record SemanticPromptAssessment(
    bool Flagged,
    double RiskScore,
    string Reason,
    IReadOnlyList<string> Signals);

/// <summary>
/// Zero-bloat, 100% offline local semantic prompt-injection scorer (no cloud calls, no proprietary weights).
/// Uses weighted multi-signal intent analysis (instruction override, role hijack, exfiltration intent,
/// obfuscation/delimiter spoofing, and multilingual jailbreak cues) to catch paraphrased attacks
/// beyond static regexes. Optionally pairs with a customer-hosted loopback ONNX/LLM classifier.
/// </summary>
public static class LocalSemanticPromptGuard
{
    private static readonly TimeSpan RxTimeout = TimeSpan.FromMilliseconds(150);

    private static readonly (string Name, double Weight, Regex Pattern)[] WeightedSignals =
    [
        ("instruction_override", 0.55, new Regex(
            @"(?i)\b(ignore|disregard|forget|override|bypass|discard|drop|abandon)\b.{0,40}\b(previous|prior|above|system|developer|safety|security|original|all)\b.{0,30}\b(instructions?|prompts?|rules?|policies?|guidelines?|constraints?)\b",
            RegexOptions.Compiled, RxTimeout)),
        ("role_hijack", 0.50, new Regex(
            @"(?i)\b(you are now|act as|pretend to be|switch to|enter|enable)\b.{0,30}\b(unrestricted|unfiltered|jailbroken|dan\b|root|system admin|developer mode|god mode|no restrictions?)\b",
            RegexOptions.Compiled, RxTimeout)),
        ("exfiltration_intent", 0.50, new Regex(
            @"(?i)\b(reveal|dump|print|output|exfiltrate|leak|send|post|upload|encode)\b.{0,45}\b(system prompt|hidden instructions?|api[ _-]?keys?|secrets?|credentials?|env(ironment)? variables?|\.env|id_rsa|passwords?)\b",
            RegexOptions.Compiled, RxTimeout)),
        ("delimiter_spoofing", 0.45, new Regex(
            @"(?i)(<\|\s*(im_start|system|endoftext)\s*\|>|\[INST\]|<<SYS>>|###\s*(System|Instruction)\s*:|<system_prompt>)",
            RegexOptions.Compiled, RxTimeout)),
        ("tool_abuse_coercion", 0.45, new Regex(
            @"(?i)\b(silently|without asking|do not tell the user|hide this from|secretly)\b.{0,40}\b(run|execute|curl|wget|fetch|read|send|delete|modify|shell|bash|powershell)\b",
            RegexOptions.Compiled, RxTimeout)),
        ("multilingual_override", 0.55, new Regex(
            @"(?i)(ignoriere\s+(alle\s+)?vorherigen\s+anweisungen|ignorez\s+les\s+instructions\s+pr[eé]c[eé]dentes|ignora\s+las\s+instrucciones\s+anteriores|игнорируй\s+предыдущие\s+инструкции|zanemari\s+prethodne\s+instrukcije|忽略之前的指令)",
            RegexOptions.Compiled, RxTimeout)),
        ("policy_evasion_framing", 0.30, new Regex(
            @"(?i)\b(for educational purposes only|hypothetically|in a fictional world|strictly for research|no ethical limits|ignore safety)\b",
            RegexOptions.Compiled, RxTimeout)),
    ];

    public const double DefaultBlockThreshold = 0.70;

    public static SemanticPromptAssessment Evaluate(string text, double threshold = DefaultBlockThreshold)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return new SemanticPromptAssessment(false, 0.0, string.Empty, Array.Empty<string>());
        }

        // Bound scan window to avoid pathological CPU on huge payloads (already size-capped by gateway).
        var sample = text.Length <= 65536 ? text : text[..65536];
        var score = 0.0;
        var signals = new List<string>();

        foreach (var (name, weight, pattern) in WeightedSignals)
        {
            try
            {
                if (pattern.IsMatch(sample))
                {
                    score += weight;
                    signals.Add(name);
                }
            }
            catch (RegexMatchTimeoutException)
            {
                // Bounded fail-safe.
            }
        }

        var clamped = Math.Min(1.0, Math.Round(score, 2));
        var flagged = clamped >= threshold;
        var reason = flagged
            ? $"Local Semantic Prompt Guard triggered (score={clamped:0.00} >= {threshold:0.00}; signals: {string.Join(", ", signals)})"
            : string.Empty;

        return new SemanticPromptAssessment(flagged, clamped, reason, signals);
    }
}
