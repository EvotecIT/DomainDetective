using System.Net;
using System.Net.Sockets;

namespace DomainDetective.Helpers;

/// <summary>Tells whether this computer can reach IPv6 addresses, so that a missing connection is not reported as a fault of a domain.</summary>
internal static class Ipv6Route {
    // An address of the root server "a". Connecting a UDP socket only picks a route and sends nothing.
    private static readonly IPEndPoint Target = new(IPAddress.Parse("2001:503:ba3e::2:30"), 53);

    internal static bool Exists() {
        try {
            using var socket = new Socket(AddressFamily.InterNetworkV6, SocketType.Dgram, ProtocolType.Udp);
            socket.Connect(Target);
            return socket.LocalEndPoint is IPEndPoint local && IsPublic(local.Address);
        } catch (SocketException) {
            return false;
        }
    }

    /// <summary>
    /// Whether an address is in the public range 2000::/3. Networks that hand out only private addresses (fd00::/8) also
    /// announce a default route, but nothing sent over it to the internet is answered.
    /// </summary>
    internal static bool IsPublic(IPAddress address) => (address.GetAddressBytes()[0] & 0xE0) == 0x20;
}
