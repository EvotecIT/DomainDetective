using System;
using System.Management.Automation;
using DomainDetective.Network;

namespace DomainDetective.PowerShell;

/// <summary>Splits IPv4 and IPv6 subnets into smaller subnets of equal size.</summary>
/// <para>Part of the DomainDetective project. Subnets are written one at a time, so very large splits can be cut short with Select-Object -First.</para>
/// <example>
///   <summary>Split a subnet into /26 subnets.</summary>
///   <code>Split-DDNetworkSubnet -Subnet '192.168.1.0/24' -PrefixLength 26</code>
/// </example>
/// <example>
///   <summary>Split a subnet into at least five parts. Eight are returned, the next power of two.</summary>
///   <code>Split-DDNetworkSubnet -Subnet '10.0.0.0/16' -Count 5</code>
/// </example>
/// <example>
///   <summary>Take the first ten /64 networks of an IPv6 allocation.</summary>
///   <code>Split-DDNetworkSubnet -Subnet '2001:db8::/32' -PrefixLength 64 | Select-Object -First 10</code>
/// </example>
[Cmdlet(VerbsCommon.Split, "DDNetworkSubnet", DefaultParameterSetName = "PrefixLength")]
[Alias("Split-NetworkSubnet")]
[OutputType(typeof(IpSubnetInfo))]
public sealed class CmdletSplitNetworkSubnet : PSCmdlet {
    /// <para>Subnets to split.</para>
    [Parameter(Mandatory = true, Position = 0, ValueFromPipeline = true, ValueFromPipelineByPropertyName = true)]
    [ValidateNotNullOrEmpty]
    public string[] Subnet { get; set; } = Array.Empty<string>();

    /// <para>Prefix length of the resulting subnets.</para>
    [Parameter(Mandatory = true, Position = 1, ParameterSetName = "PrefixLength")]
    [ValidateRange(0, 128)]
    public int PrefixLength { get; set; }

    /// <para>Number of subnets needed. It is rounded up to a power of two.</para>
    [Parameter(Mandatory = true, ParameterSetName = "Count")]
    [ValidateRange(1, int.MaxValue)]
    public int Count { get; set; }

    /// <summary>Writes the parts of each subnet.</summary>
    protected override void ProcessRecord() {
        foreach (string text in Subnet) {
            if (!NetworkSubnetInput.TryParse(this, text, out IpCidrRange subnet)) {
                continue;
            }
            try {
                int prefixLength = ParameterSetName == "Count"
                    ? IpSubnetCalculator.GetPrefixLengthForCount(subnet, Count)
                    : PrefixLength;
                foreach (IpCidrRange part in IpSubnetCalculator.Split(subnet, prefixLength)) {
                    WriteObject(IpSubnetCalculator.Describe(part));
                }
            } catch (ArgumentOutOfRangeException exception) {
                WriteError(new ErrorRecord(exception, "InvalidSplit", ErrorCategory.InvalidArgument, text));
            }
        }
    }
}
