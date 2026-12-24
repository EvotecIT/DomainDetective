using ConsoleMonster.Canvas;
using ConsoleMonster.Glyphs;
using ConsoleMonster.Layout;
using ConsoleMonster.Styling;
using ConsoleMonster.Widgets;

namespace DomainDetective.Reports.Console;

/// <summary>One status symbol in the terminal's own glyphs: a tick, a triangle, or plain ASCII.</summary>
internal sealed class StatusSymbol : IWidget {
    private readonly StatusKind _status;

    public StatusSymbol(StatusKind status) => _status = status;

    private TextBlock Text(RenderContext context) => TextBlock.Plain(context.Glyphs.StatusSymbol(_status), _status.ToToken());

    public Size Measure(Constraints constraints, RenderContext context) => Text(context).Measure(constraints, context);

    public void Render(Region region, RenderContext context) => Text(context).Render(region, context);
}
