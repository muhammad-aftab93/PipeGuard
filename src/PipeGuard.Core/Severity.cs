namespace PipeGuard.Core;

/// <summary>
/// Severity level assigned to a security finding.
/// </summary>
public enum Severity
{
    /// <summary>Low severity: hardening advice, unlikely to be exploitable alone.</summary>
    Low,

    /// <summary>Medium severity: exploitable under specific conditions.</summary>
    Medium,

    /// <summary>High severity: directly exploitable weakness in the pipeline.</summary>
    High,

    /// <summary>Critical severity: likely leads to secret theft or code execution.</summary>
    Critical
}
