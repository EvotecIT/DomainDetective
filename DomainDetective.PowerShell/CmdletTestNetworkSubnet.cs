using System;
using System.Collections.Generic;
using System.Management.Automation;
using DomainDetective.Network;

namespace DomainDetective.PowerShell;

/// <summary>Tests whether addresses or whole subnets lie inside any of the given subnets.</summary>
/// <para>Part of the DomainDetective project. No network lookups are made.</para>
/// <example>
///   <summary>Find the subnets that contain an address, smallest first.</summary>
///   <code>Test-DDNetworkSubnet -Address '10.1.2.3' -Subnet '10.0.0.0/8', '10.1.0.0/16', '192.168.0.0/16'</code>
/// </example>
/// <example>
///   <summary>Keep only the addresses that are outside a subnet.</summary>
///   <code>'2001:db8::1', '2001:db9::1' | Where-Object { -not (Test-DDNetworkSubnet -Address $_ -Subnet '2001:db8::/32' -Quiet) }</code>
/// </example>
[Cmdlet(VerbsDiagnostic.Test, "DDNetworkSubnet")]
[Alias("Test-NetworkSubnet")]
[OutputType(typeof(IpSubnetMatch), typeof(bool))]
public sealed class CmdletTestNetworkSubnet : PSCmdlet {
    private readonly List<IpCidrRange> _subnets = new();

    /// <para>Addresses or subnets to look for.</para>
    [Parameter(Mandatory = true, Position = 0, ValueFromPipeline = true)]
    [ValidateNotNullOrEmpty]
    public string[] Address { get; set; } = Array.Empty<string>();

    /// <para>Subnets to look in.</para>
    [Parameter(Mandatory = true, Position = 1)]
    [ValidateNotNullOrEmpty]
    public string[] Subnet { get; set; } = Array.Empty<string>();

    /// <para>Returns only true or false for each address.</para>
    [Parameter(Mandatory = false)]
    public SwitchParameter Quiet { get; set; }

    /// <summary>Reads the subnets to look in.</summary>
    protected override void BeginProcessing() {
        foreach (string text in Subnet) {
            if (!IpSubnetCalculator.TryParse(text, out IpCidrRange subnet)) {
                ThrowTerminatingError(NetworkSubnetInput.CreateError(text));
            }
            _subnets.Add(subnet);
        }
    }

    /// <summary>Writes the result for each address.</summary>
    protected override void ProcessRecord() {
        foreach (string text in Address) {
            if (NetworkSubnetInput.TryParse(this, text, out IpCidrRange address)) {
                IpSubnetMatch match = IpSubnetCalculator.Match(address, _subnets);
                WriteObject(Quiet ? match.IsInside : match);
            }
        }
    }
}
