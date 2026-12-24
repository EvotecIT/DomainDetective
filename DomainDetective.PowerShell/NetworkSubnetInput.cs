using System;
using System.Management.Automation;
using DomainDetective.Network;

namespace DomainDetective.PowerShell;

/// <summary>Reads subnets given to the subnet cmdlets and reports the ones that cannot be read.</summary>
internal static class NetworkSubnetInput {
    internal static bool TryParse(Cmdlet cmdlet, string text, out IpCidrRange subnet) {
        if (IpSubnetCalculator.TryParse(text, out subnet)) {
            return true;
        }
        cmdlet.WriteError(CreateError(text));
        return false;
    }

    internal static ErrorRecord CreateError(string text) => new(
        new FormatException($"'{text}' is not a valid IPv4 or IPv6 subnet."),
        "InvalidSubnet",
        ErrorCategory.InvalidArgument,
        text);
}
