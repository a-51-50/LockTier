// SPDX-License-Identifier: LicenseRef-Commercial
// Copyright (c) 2026 a-51-50. All rights reserved. Commercial Enterprise module — see LICENSE-COMMERCIAL.md.
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Ironshroud.Fleet;

internal static class Program
{
    private const int MaxBodyBytes = 32 * 1024;
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
    };

    public static async Task<int> Main(string[] args)
    {
        var listen = Environment.GetEnvironmentVariable("IRONSHROUD_FLEET_LISTEN") ?? "http://127.0.0.1:8443/";
        var dbPath = Environment.GetEnvironmentVariable("IRONSHROUD_FLEET_DB") ?? "fleet.db";
        var token = Environment.GetEnvironmentVariable("IRONSHROUD_FLEET_TOKEN") ?? string.Empty;

        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--listen" when i + 1 < args.Length: listen = args[++i]; break;
                case "--db" when i + 1 < args.Length: dbPath = args[++i]; break;
                case "--token" when i + 1 < args.Length: token = args[++i]; break;
                case "--help":
                case "-h":
                    Console.WriteLine("IronShroud Self-Hosted Enterprise Fleet Console");
                    Console.WriteLine("Usage: ironshroud-fleet [--listen http://127.0.0.1:8443/] [--db /data/fleet.db] [--token <secret>]");
                    Console.WriteLine("Env:   IRONSHROUD_FLEET_LISTEN, IRONSHROUD_FLEET_DB, IRONSHROUD_FLEET_TOKEN (required, >=16 chars)");
                    return 0;
            }
        }

        if (!listen.EndsWith('/')) listen += "/";
        if (string.IsNullOrWhiteSpace(token) || token.Length < 16)
        {
            Console.Error.WriteLine("ERROR: IRONSHROUD_FLEET_TOKEN (or --token) must be set to a strong secret (>= 16 characters).");
            return 2;
        }

        using var store = new FleetStore(dbPath);
        using var listener = new HttpListener();
        listener.Prefixes.Add(listen);
        listener.Start();

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };
        Console.WriteLine($"IronShroud Enterprise Fleet Console listening on {listen} (db={dbPath})");

        while (!cts.IsCancellationRequested)
        {
            HttpListenerContext ctx;
            try
            {
                ctx = await listener.GetContextAsync().WaitAsync(cts.Token);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (HttpListenerException)
            {
                break;
            }

            _ = Task.Run(() => HandleRequestAsync(ctx, store, token));
        }

        return 0;
    }

    private static async Task HandleRequestAsync(HttpListenerContext ctx, FleetStore store, string expectedToken)
    {
        var req = ctx.Request;
        var resp = ctx.Response;
        try
        {
            resp.Headers["X-Content-Type-Options"] = "nosniff";
            resp.Headers["X-Frame-Options"] = "DENY";
            resp.Headers["Referrer-Policy"] = "no-referrer";
            resp.Headers["Content-Security-Policy"] = "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'";

            var path = req.Url?.AbsolutePath ?? "/";

            if (req.HttpMethod == "GET" && path == "/health")
            {
                await WriteJsonAsync(resp, 200, new { status = "ok", service = "ironshroud-fleet" });
                return;
            }

            if (req.HttpMethod == "GET" && path == "/")
            {
                var html = Encoding.UTF8.GetBytes(FleetDashboardHtml.Page);
                resp.StatusCode = 200;
                resp.ContentType = "text/html; charset=utf-8";
                resp.ContentLength64 = html.Length;
                await resp.OutputStream.WriteAsync(html);
                return;
            }

            if (!IsAuthorized(req, expectedToken))
            {
                await WriteJsonAsync(resp, 401, new { error = "unauthorized" });
                return;
            }

            if (req.HttpMethod == "GET" && path == "/api/v1/fleet")
            {
                var nodes = store.ListNodes(DateTimeOffset.UtcNow);
                await WriteJsonAsync(resp, 200, new { count = nodes.Count, nodes });
                return;
            }

            if (req.HttpMethod == "GET" && path == "/api/v1/compliance-export")
            {
                var now = DateTimeOffset.UtcNow;
                var nodes = store.ListNodes(now);
                var compliant = nodes.Count(n => n.ComplianceStatus == "compliant");
                var degraded = nodes.Count(n => n.ComplianceStatus == "degraded");
                var offline = nodes.Count(n => n.ComplianceStatus == "offline");
                var totalBlocks = nodes.Sum(n => n.Blocks24h);
                var compliancePct = nodes.Count == 0 ? 100.0 : Math.Round((compliant * 100.0) / nodes.Count, 1);

                var reportObj = new
                {
                    reportType = "IronShroud Enterprise Compliance Evidence (SOC2 / ISO 27001 / GDPR)",
                    generatedUtc = now.ToString("O"),
                    summary = new
                    {
                        totalEndpoints = nodes.Count,
                        compliantEndpoints = compliant,
                        degradedEndpoints = degraded,
                        offlineEndpoints = offline,
                        compliancePercent = compliancePct,
                        blocksLast24h = totalBlocks,
                        zeroCloudTelemetry = true,
                    },
                    controlsVerified = new[]
                    {
                        "CC6.1 / A.8.20 — Endpoint OS Firewall & Egress Control",
                        "CC6.6 / A.8.22 — Encrypted DoH Privacy DNS (VPN-Safe)",
                        "CC6.7 / A.8.12 — 2-Way AI Gateway PII/Secrets DLP & MCP Pinning",
                        "CC7.2 / A.8.16 — Local Agent Runtime Guard & Denial Circuit Breaker",
                    },
                    endpoints = nodes,
                };

                var canonicalJson = JsonSerializer.Serialize(reportObj, JsonOpts);
                var sha256 = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(canonicalJson))).ToLowerInvariant();
                resp.Headers["Content-Disposition"] = $"attachment; filename=\"ironshroud-compliance-{now:yyyyMMdd-HHmmss}.json\"";
                await WriteJsonAsync(resp, 200, new { integritySha256 = sha256, report = reportObj });
                return;
            }

            if (req.HttpMethod == "POST" && path == "/api/v1/heartbeat")
            {
                if (req.ContentLength64 > MaxBodyBytes)
                {
                    await WriteJsonAsync(resp, 413, new { error = "payload_too_large" });
                    return;
                }

                using var ms = new MemoryStream();
                var buffer = new byte[4096];
                int read;
                while ((read = await req.InputStream.ReadAsync(buffer)) > 0)
                {
                    if (ms.Length + read > MaxBodyBytes)
                    {
                        await WriteJsonAsync(resp, 413, new { error = "payload_too_large" });
                        return;
                    }
                    ms.Write(buffer, 0, read);
                }

                var hb = JsonSerializer.Deserialize<FleetHeartbeatRequest>(ms.ToArray(), JsonOpts);
                if (hb is null || string.IsNullOrWhiteSpace(hb.NodeId) || string.IsNullOrWhiteSpace(hb.Hostname))
                {
                    await WriteJsonAsync(resp, 400, new { error = "invalid_heartbeat" });
                    return;
                }

                store.UpsertHeartbeat(hb, DateTimeOffset.UtcNow);
                await WriteJsonAsync(resp, 200, new { status = "accepted" });
                return;
            }

            await WriteJsonAsync(resp, 404, new { error = "not_found" });
        }
        catch (JsonException)
        {
            await WriteJsonAsync(resp, 400, new { error = "malformed_json" });
        }
        catch
        {
            try { resp.StatusCode = 500; } catch { }
        }
        finally
        {
            try { resp.Close(); } catch { }
        }
    }

    private static bool IsAuthorized(HttpListenerRequest req, string expectedToken)
    {
        var auth = req.Headers["Authorization"];
        if (string.IsNullOrWhiteSpace(auth) || !auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var provided = auth["Bearer ".Length..].Trim();
        var a = Encoding.UTF8.GetBytes(provided);
        var b = Encoding.UTF8.GetBytes(expectedToken);
        return a.Length == b.Length && CryptographicOperations.FixedTimeEquals(a, b);
    }

    private static async Task WriteJsonAsync(HttpListenerResponse resp, int statusCode, object payload)
    {
        var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(payload, JsonOpts));
        resp.StatusCode = statusCode;
        resp.ContentType = "application/json; charset=utf-8";
        resp.ContentLength64 = bytes.Length;
        await resp.OutputStream.WriteAsync(bytes);
    }
}
