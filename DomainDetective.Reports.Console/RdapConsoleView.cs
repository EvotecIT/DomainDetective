using System;
using System.Collections.Generic;
using System.Linq;
using ConsoleMonster.Layout;
using ConsoleMonster.Styling;
using ConsoleMonster.Widgets;

namespace DomainDetective.Reports.Console;

/// <summary>Draws RDAP answers about addresses, networks, contacts and name servers: who holds them and whom to write to.</summary>
public static class RdapConsoleView {
    /// <summary>The network an address belongs to.</summary>
    public static IWidget Build(RdapIpNetwork network) {
        if (network == null) throw new ArgumentNullException(nameof(network));
        string range = $"{network.StartAddress} - {network.EndAddress}";
        string[] blocks = (network.Cidr0Cidrs ?? Array.Empty<RdapCidr0>())
            .Select(static block => $"{block.V4Prefix ?? block.V6Prefix}/{block.Length}").ToArray();
        if (blocks.Length == 0 && !string.IsNullOrWhiteSpace(network.Cidr)) {
            blocks = new[] { network.Cidr! };
        }
        KeyValueList details = ViewParts.Details(("Name", network.Name), ("Range", range), ("Blocks", string.Join(", ", blocks)), ("Type", network.Type), ("Country", network.Country),
            ("Handle", network.Handle), ("Part of", network.ParentHandle), ("Registered", Date(network.Registered)), ("Last changed", Date(network.LastChanged)));
        return Resource(blocks.Length == 1 ? blocks[0] : range, "network", network.Registrant, network.AbuseContact, details, network.Entities);
    }

    /// <summary>An autonomous system.</summary>
    public static IWidget Build(RdapAutnum system) {
        if (system == null) throw new ArgumentNullException(nameof(system));
        string number = system.Start == null ? system.Handle ?? "AS" : system.End == null || system.End == system.Start ? $"AS{system.Start}" : $"AS{system.Start} - AS{system.End}";
        KeyValueList details = ViewParts.Details(("Name", system.Name), ("Type", system.Type), ("Country", system.Country), ("Handle", system.Handle),
            ("Registered", Date(system.Registered)), ("Last changed", Date(system.LastChanged)));
        return Resource(number, "autonomous system", system.Registrant, system.AbuseContact, details, system.Entities);
    }

    /// <summary>A person or organization.</summary>
    public static IWidget Build(RdapEntity entity) {
        if (entity == null) throw new ArgumentNullException(nameof(entity));
        var details = ViewParts.Details(("Handle", entity.Handle), ("Roles", string.Join(", ", entity.Roles)), ("Status", string.Join(", ", entity.Status)),
            ("Registered", Date(RdapEvent.FindDate(entity.Events, RdapEventAction.Registration))), ("Last changed", Date(RdapEvent.FindDate(entity.Events, RdapEventAction.LastChanged))));
        var page = new Rows { Gap = 1 }
            .Add(new HeaderBar(Name(entity) ?? entity.Handle ?? "Contact") { Subtitle = "registry contact", Detail = "RDAP" })
            .Add(ViewParts.Pair(new Panel(Contact(entity.Contact), "Contact"), new Panel(details, "Details")));
        return AddContacts(page, entity.Entities);
    }

    /// <summary>A name server and its registered addresses.</summary>
    public static IWidget Build(RdapNameserver server) {
        if (server == null) throw new ArgumentNullException(nameof(server));
        var addresses = new Rows();
        foreach (string address in (server.IpAddresses?.V4 ?? new List<string>()).Concat(server.IpAddresses?.V6 ?? new List<string>())) {
            addresses.Add(TextBlock.Plain(address));
        }
        if (addresses.Children.Count == 0) {
            addresses.Add(TextBlock.Plain("The registry lists no addresses.", ThemeToken.Muted));
        }
        var details = ViewParts.Details(("Handle", server.Handle), ("Status", string.Join(", ", server.Status)),
            ("Registered", Date(RdapEvent.FindDate(server.Events, RdapEventAction.Registration))), ("Last changed", Date(RdapEvent.FindDate(server.Events, RdapEventAction.LastChanged))));
        var shown = new Panel(addresses, "Addresses");
        bool hasDetails = !string.IsNullOrWhiteSpace(server.Handle) || server.Status.Count > 0 || server.Events.Count > 0;
        return new Rows { Gap = 1 }
            .Add(new HeaderBar((server.LdhName ?? "Name server").ToLowerInvariant()) { Subtitle = "name server", Detail = "RDAP" })
            .Add(hasDetails ? ViewParts.Pair(shown, new Panel(details, "Details")) : shown);
    }

    private static Rows Resource(string title, string kind, RdapEntity? holder, RdapContact? abuse, KeyValueList details, IEnumerable<RdapEntity>? entities) {
        var who = new Rows { Gap = 1 };
        who.Add(holder == null ? TextBlock.Plain("The registry does not name the holder.", ThemeToken.Muted) : ViewParts.Finding(StatusKind.Info, Name(holder) ?? holder.Handle ?? "-", string.Empty, string.Empty));
        var page = new Rows { Gap = 1 }
            .Add(new HeaderBar(title) { Subtitle = kind, Detail = "RDAP" })
            .Add(ViewParts.Pair(new Panel(who, "Held by"), new Panel(Contact(abuse), "Report abuse to")))
            .Add(new Panel(details, "Details"));
        return AddContacts(page, entities);
    }

    /// <summary>Everyone the registry lists, one row for each role holder.</summary>
    private static Rows AddContacts(Rows page, IEnumerable<RdapEntity>? entities) {
        List<RdapEntity> listed = Flatten(entities).ToList();
        if (listed.Count == 0) {
            return page;
        }
        Table table = new Table().Column("Role").Column("Name").Column("Email").Column("Phone").Column("Handle");
        foreach (RdapEntity entity in listed) {
            RdapContact? contact = entity.Contact;
            table.PlainRow(string.Join(", ", entity.Roles), Name(entity) ?? "-", contact == null ? string.Empty : string.Join(", ", contact.Emails),
                contact == null ? string.Empty : string.Join(", ", contact.Phones), entity.Handle ?? string.Empty);
        }
        return page.Add(new Panel(table, "Contacts"));
    }

    private static IEnumerable<RdapEntity> Flatten(IEnumerable<RdapEntity>? entities) =>
        (entities ?? Enumerable.Empty<RdapEntity>()).Where(static entity => entity != null).SelectMany(static entity => new[] { entity }.Concat(Flatten(entity.Entities)));

    private static IWidget Contact(RdapContact? contact) => contact == null
        ? TextBlock.Plain("The registry lists no contact.", ThemeToken.Muted)
        : ViewParts.Details(("Name", contact.Name), ("Organization", contact.Organization), ("Email", string.Join(", ", contact.Emails)), ("Phone", string.Join(", ", contact.Phones)));

    private static string? Name(RdapEntity entity) =>
        entity.Contact is { } contact ? new[] { contact.Name, contact.Organization }.FirstOrDefault(static name => !string.IsNullOrWhiteSpace(name)) : null;

    private static string? Date(DateTimeOffset? time) => time == null ? null : ViewParts.Date(time);
}
