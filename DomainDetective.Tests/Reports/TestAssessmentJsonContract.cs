using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using DomainDetective.Reports;

namespace DomainDetective.Tests;

/// <summary>Other tools store the assessment JSON and read it back with later versions.</summary>
public class TestAssessmentJsonContract {
    [Fact]
    public void StoredAssessmentKeepsEveryValue() {
        string stored = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Data", "Contracts", "domain-assessment.json"));

        DomainAssessmentReport report = DomainAssessmentJson.Deserialize(stored)!;

        using JsonDocument expected = JsonDocument.Parse(stored);
        using JsonDocument actual = JsonDocument.Parse(DomainAssessmentJson.Serialize(report));
        AssertContains(expected.RootElement, actual.RootElement, "$");
    }

    // New properties are fine; a renamed or removed one, or a changed value, is not.
    private static void AssertContains(JsonElement expected, JsonElement actual, string path) {
        Assert.True(expected.ValueKind == actual.ValueKind, $"{path} changed from {expected.ValueKind} to {actual.ValueKind}.");
        if (expected.ValueKind == JsonValueKind.Object) {
            foreach (JsonProperty property in expected.EnumerateObject()) {
                Assert.True(actual.TryGetProperty(property.Name, out JsonElement value), $"{path}.{property.Name} is missing.");
                AssertContains(property.Value, value, $"{path}.{property.Name}");
            }
        } else if (expected.ValueKind == JsonValueKind.Array) {
            JsonElement[] before = expected.EnumerateArray().ToArray();
            JsonElement[] after = actual.EnumerateArray().ToArray();
            Assert.True(before.Length == after.Length, $"{path} has {after.Length} items instead of {before.Length}.");
            for (int i = 0; i < before.Length; i++) {
                AssertContains(before[i], after[i], $"{path}[{i}]");
            }
        } else {
            Assert.True(expected.GetRawText() == actual.GetRawText(), $"{path} changed from {expected.GetRawText()} to {actual.GetRawText()}.");
        }
    }
}
