using System;
using System.Collections.Generic;
using System.Management.Automation;
using DomainDetective.Network;

namespace DomainDetective.PowerShell;

/// <summary>Merges subnets, addresses and ranges into the fewest subnets that cover the same addresses.</summary>
/// <para>Part of the DomainDetective project. Useful for shortening SPF records, firewall rules and allow lists.</para>
/// <example>
///   <summary>Merge neighboring and overlapping subnets.</summary>
///   <code>Merge-DDNetworkSubnet -Subnet '10.0.0.0/25', '10.0.0.128/25', '10.0.0.7'</code>
/// </example>
/// <example>
///   <summary>Turn an address range into subnets.</summary>
///   <code>'192.0.2.10 - 192.0.2.20' | Merge-DDNetworkSubnet</code>
/// </example>
/// <example>
///   <summary>Merge the addresses an SPF record resolves to.</summary>
///   <code>(Get-DDDomainFlattenedSpfIp -DomainName 'example.com').UniqueIps | Merge-DDNetworkSubnet</code>
/// </example>
[Cmdlet(VerbsData.Merge, "DDNetworkSubnet")]
[Alias("Merge-NetworkSubnet")]
[OutputType(typeof(IpSubnetInfo))]
public sealed class CmdletMergeNetworkSubnet : PSCmdlet {
    private readonly List<string> _entries = new();

    /// <para>Subnets, addresses, or ranges written as "first - last".</para>
    [Parameter(Mandatory = true, Position = 0, ValueFromPipeline = true, ValueFromPipelineByPropertyName = true)]
    [ValidateNotNullOrEmpty]
    public string[] Subnet { get; set; } = Array.Empty<string>();

    /// <summary>Collects the entries to merge.</summary>
    protected override void ProcessRecord() {
        foreach (string entry in Subnet) {
            if (IpSubnetCalculator.IsSubnetOrRange(entry)) {
                _entries.Add(entry);
            } else {
                WriteError(NetworkSubnetInput.CreateError(entry));
            }
        }
    }

    /// <summary>Writes the merged subnets.</summary>
    protected override void EndProcessing() {
        foreach (IpCidrRange subnet in IpSubnetCalculator.Merge(_entries)) {
            WriteObject(IpSubnetCalculator.Describe(subnet));
        }
    }
}
