
using System.Reflection;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using ThreatForge.Api.Controllers;
using ThreatForge.Api.Services;
using Xunit;

namespace ThreatForge.Api.Tests;

public sealed class IngestionHealthControllerTests
{
    private static IngestionHealthSnapshot CreateSnapshot()
    {
        var now = DateTimeOffset.UtcNow;

        return new IngestionHealthSnapshot(
            CheckedAtUtc: now,
            OverallStatus: "healthy",
            Sources:
            [
                new IngestionSourceHealth(
                    SourceId: 1,
                    SourceName: "ThreatFox",
                    IsActive: true,
                    HealthStatus: "healthy",
                    ObservationCount: 12247,
                    LatestRunId: 40,
                    LatestRunStatus: "completed",
                    LatestRunStartedAtUtc: now.AddMinutes(-2),
                    LatestRunCompletedAtUtc: now.AddMinutes(-1),
                    LastSuccessfulIngestionUtc:
                        now.AddMinutes(-1),
                    LatestRecordsReceived: 1000,
                    LatestRecordsNormalized: 1000,
                    LatestRecordsRejected: 0
                )
            ],
            RecentRuns:
            [
                new RecentIngestionRun(
                    RunId: 40,
                    SourceName: "ThreatFox",
                    Status: "completed",
                    StartedAtUtc: now.AddMinutes(-2),
                    CompletedAtUtc: now.AddMinutes(-1),
                    RecordsReceived: 1000,
                    RecordsNormalized: 1000,
                    RecordsRejected: 0
                )
            ]
        );
    }

    [Fact]
    public async Task GetHealth_ReturnsOkWithSnapshot()
    {
        var snapshot = CreateSnapshot();

        var service = new FakeHealthService(
            _ => Task.FromResult(snapshot)
        );

        var controller =
            new IngestionHealthController(service);

        var result = await controller.GetHealth(
            CancellationToken.None
        );

        var ok = Assert.IsType<OkObjectResult>(result);

        var returned = Assert.IsType<
            IngestionHealthSnapshot
        >(ok.Value);

        Assert.Same(snapshot, returned);
        Assert.Equal("healthy", returned.OverallStatus);
        Assert.Single(returned.Sources);
        Assert.Single(returned.RecentRuns);

        Assert.Equal(
            "ThreatFox",
            returned.Sources[0].SourceName
        );

        Assert.Equal(
            12247,
            returned.Sources[0].ObservationCount
        );
    }

    [Fact]
    public async Task GetHealth_PreservesDegradedStatus()
    {
        var original = CreateSnapshot();

        var snapshot = original with
        {
            OverallStatus = "degraded"
        };

        var service = new FakeHealthService(
            _ => Task.FromResult(snapshot)
        );

        var controller =
            new IngestionHealthController(service);

        var result = await controller.GetHealth(
            CancellationToken.None
        );

        var ok = Assert.IsType<OkObjectResult>(result);

        var returned = Assert.IsType<
            IngestionHealthSnapshot
        >(ok.Value);

        Assert.Equal(
            "degraded",
            returned.OverallStatus
        );
    }

    [Fact]
    public async Task GetHealth_ForwardsCancellationToken()
    {
        using var source =
            new CancellationTokenSource();

        CancellationToken receivedToken = default;

        var service = new FakeHealthService(token =>
        {
            receivedToken = token;

            return Task.FromResult(
                CreateSnapshot()
            );
        });

        var controller =
            new IngestionHealthController(service);

        await controller.GetHealth(source.Token);

        Assert.Equal(
            source.Token,
            receivedToken
        );
    }

    [Fact]
    public async Task GetHealth_DatabaseFailureReturns503()
    {
        var service = new FakeHealthService(
            _ => Task.FromException<IngestionHealthSnapshot>(
                new InvalidOperationException(
                    "Simulated database failure"
                )
            )
        );

        var controller =
            new IngestionHealthController(service);

        var result = await controller.GetHealth(
            CancellationToken.None
        );

        var unavailable =
            Assert.IsType<ObjectResult>(result);

        Assert.Equal(
            StatusCodes.Status503ServiceUnavailable,
            unavailable.StatusCode
        );
    }

    [Fact]
    public async Task GetHealth_DoesNotExposeExceptionDetails()
    {
        const string secret =
            "SECRET_CONNECTION_STRING_TEST";

        var service = new FakeHealthService(
            _ => Task.FromException<IngestionHealthSnapshot>(
                new Exception(secret)
            )
        );

        var controller =
            new IngestionHealthController(service);

        var result = await controller.GetHealth(
            CancellationToken.None
        );

        var unavailable =
            Assert.IsType<ObjectResult>(result);

        var responseJson =
            System.Text.Json.JsonSerializer.Serialize(
                unavailable.Value
            );

        Assert.Equal(
            StatusCodes.Status503ServiceUnavailable,
            unavailable.StatusCode
        );

        Assert.DoesNotContain(
            secret,
            responseJson
        );

        Assert.Contains(
            "ThreatForge.IngestionHealth",
            responseJson
        );
    }

    [Fact]
    public async Task GetHealth_PropagatesRequestCancellation()
    {
        using var source =
            new CancellationTokenSource();

        source.Cancel();

        var service = new FakeHealthService(
            token => Task.FromCanceled<
                IngestionHealthSnapshot
            >(token)
        );

        var controller =
            new IngestionHealthController(service);

        await Assert.ThrowsAnyAsync<
            OperationCanceledException
        >(
            () => controller.GetHealth(
                source.Token
            )
        );
    }

    [Fact]
    public void Controller_RequiresIntelligenceReadPolicy()
    {
        var attribute =
            typeof(IngestionHealthController)
                .GetCustomAttribute<
                    AuthorizeAttribute
                >();

        Assert.NotNull(attribute);

        Assert.Equal(
            "IntelligenceRead",
            attribute.Policy
        );
    }

    [Fact]
    public void Controller_UsesExpectedRoute()
    {
        var route =
            typeof(IngestionHealthController)
                .GetCustomAttribute<
                    RouteAttribute
                >();

        Assert.NotNull(route);

        Assert.Equal(
            "api/v1/ingestion/health",
            route.Template
        );

        var method =
            typeof(IngestionHealthController)
                .GetMethod("GetHealth");

        Assert.NotNull(method);

        Assert.NotNull(
            method.GetCustomAttribute<
                HttpGetAttribute
            >()
        );
    }

    private sealed class FakeHealthService
        : IIngestionHealthService
    {
        private readonly Func<
            CancellationToken,
            Task<IngestionHealthSnapshot>
        > _handler;

        public FakeHealthService(
            Func<
                CancellationToken,
                Task<IngestionHealthSnapshot>
            > handler)
        {
            _handler = handler;
        }

        public Task<IngestionHealthSnapshot>
            GetSnapshotAsync(
                CancellationToken cancellationToken = default)
        {
            return _handler(cancellationToken);
        }
    }
}
