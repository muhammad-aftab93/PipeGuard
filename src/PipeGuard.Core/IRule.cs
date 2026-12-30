namespace PipeGuard.Core;

/// <summary>
/// A single security check that can be run against a workflow document.
/// Every rule is independent: it only reads the document and yields findings.
/// </summary>
public interface IRule
{
    /// <summary>Stable rule identifier, for example "PG001". Never reuse an ID.</summary>
    string Id { get; }

    /// <summary>Short human-readable rule name shown in reports.</summary>
    string Name { get; }

    /// <summary>
    /// Evaluates the rule against one workflow document.
    /// </summary>
    /// <param name="document">The workflow file to check.</param>
    /// <returns>All findings for this rule; empty when the workflow is clean.</returns>
    IEnumerable<Finding> Evaluate(WorkflowDocument document);
}
