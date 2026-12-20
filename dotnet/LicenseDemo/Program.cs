// SPDX-FileCopyrightText: 2026 evgp <https://github.com/evgp>
// SPDX-License-Identifier: MIT
//
// A tiny console app whose only job is to have real NuGet dependencies
// (direct and transitive) for the license-compliance pipeline to look at.
using Newtonsoft.Json;
using Polly;
using Serilog;

Log.Logger = new LoggerConfiguration().WriteTo.Console().CreateLogger();

var retry = new ResiliencePipelineBuilder()
    .AddRetry(new() { MaxRetryAttempts = 2, Delay = TimeSpan.Zero })
    .Build();

var payload = retry.Execute(() => JsonConvert.SerializeObject(new { service = "license-demo", ok = true }));
Log.Information("Payload: {Payload}", payload);
