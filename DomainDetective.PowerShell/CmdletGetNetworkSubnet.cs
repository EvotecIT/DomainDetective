using System;
using System.Management.Automation;
using DomainDetective.Network;

namespace DomainDetective.PowerShell;

/// <summary>Shows the masks, usable addresses, size and scope of IPv4 and IPv6 subnets.</summary>
/// <para>Part of the DomainDetective project. No network lookups are made.</para>
/// <example>
///   <summary>Describe the subnet an address belongs to.</summary>
///   <code>Get-DDNetworkSubnet -Subnet '192.168.1.77/26'</code>
/// </example>
/// <example>
///   <summary>Use a subnet mask instead of a prefix length.</summary>
///   <code>Get-DDNetworkSubnet -Subnet '10.20.30.40 255.255.240.0'</code>
/// </example>
/// <example>
///   <summary>Describe an IPv6 subnet.</summary>
///   <code>'2001:db8:10::/48' | Get-DDNetworkSubnet</code>
/// </example>
[Cmdlet(VerbsCommon.Get, "DDNetworkSubnet")]
[Alias("Get-NetworkSubnet")]
[OutputType(typeof(IpSubnetInfo))]
public sealed class CmdletGetNetworkSubnet : PSCmdlet {
    /// <para>Subnets in CIDR notation, addresses with a subnet mask, or single addresses.</para>
    [Parameter(Mandatory = true, Position = 0, ValueFromPipeline = true, ValueFromPipelineByPropertyName = true)]
    [ValidateNotNullOrEmpty]
    public string[] Subnet { get; set; } = Array.Empty<string>();

    /// <summary>Writes the details of each subnet.</summary>
    protected override void ProcessRecord() {
        foreach (string text in Subnet) {
            if (NetworkSubnetInput.TryParse(this, text, out IpCidrRange subnet)) {
                WriteObject(IpSubnetCalculator.Describe(subnet));
            }
        }
    }
}
