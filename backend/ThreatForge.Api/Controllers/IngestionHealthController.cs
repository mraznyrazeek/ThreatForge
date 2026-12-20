
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Npgsql;
using ThreatForge.Api.Services;

namespace ThreatForge.Api.Controllers;

[ApiController]
[Authorize(Policy = "IntelligenceRead")]
[Route("api/v1/ingestion/health")]
public sealed class IngestionHealthController : ControllerBase
{
    private readonly IIngestionHealthService _healthService;

    private readonly ILogger<IngestionHealthController>? _logger;

    public IngestionHealthController(
        IIngestionHealthService healthService,
        ILogger<IngestionHealthController>? logger = null)
    {
        _healthService = healthService;
        _logger = logger;
    }

    [HttpGet]
    [ProducesResponseType(
        typeof(IngestionHealthSnapshot),
        StatusCodes.Status200OK
    )]
    [ProducesResponseType(
        StatusCodes.Status401Unauthorized
    )]
    [ProducesResponseType(
        StatusCodes.Status403Forbidden
    )]
    [ProducesResponseType(
        StatusCodes.Status503ServiceUnavailable
    )]
    public async Task<IActionResult> GetHealth(
        CancellationToken cancellationToken)
    {
        try
        {
            var snapshot =
                await _healthService.GetSnapshotAsync(
                    cancellationToken
                );

            return Ok(snapshot);
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            // Log only safe diagnostic metadata.
            // Never log connection strings, SQL text,
            // credentials, or exception messages.

            _logger?.LogError(
                "Ingestion health query failed. " +
                "ExceptionType={ExceptionType}; " +
                "SqlState={SqlState}",
                exception.GetType().Name,
                exception is PostgresException postgres
                    ? postgres.SqlState
                    : "not-postgresql"
            );

            return StatusCode(
                StatusCodes.Status503ServiceUnavailable,
                new
                {
                    Status = "unavailable",
                    Service = "ThreatForge.IngestionHealth",
                    Message =
                        "Ingestion health data is currently unavailable."
                }
            );
        }
    }
}
