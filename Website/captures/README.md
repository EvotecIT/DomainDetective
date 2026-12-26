# Terminal examples

The pictures and replays on the home page, `/terminal/` and `/dnsclientx/` are recordings of the real commands. Nothing
here is drawn or edited by hand.

| Path | What it is |
| --- | --- |
| `scenes.json` | One entry per example: title, text, the CLI and PowerShell commands, and the keys a replay presses |
| `inputs/` | The invented `contoso.example`: DNS zone, last week's zone, registration, baseline, certificates and the answer times of its DNS servers |
| `recordings/` | What the commands wrote to a terminal, as asciicast files: 120 and 54 columns, dark and light |
| `../tools/TerminalFrames/` | Records, renders and checks them, using ConsoleMonster's recorder, exporter and player |
| `../static/terminal/`, `../data/terminal.json` | Rendered from the recordings. Do not edit them |

`{today+30d}` in an input becomes that date when a recording starts, so "days left" stays the same.

## Change an example

Edit `scenes.json` or `inputs/`, then run from the repository root:

```powershell
dotnet run --project Website/tools/TerminalFrames -c Release -- capture Website          # all, or add scene ids
dotnet run --project Website/tools/TerminalFrames -c Release -- render Website
pwsh ./Website/build/Test-TerminalFrames.ps1
```

`capture` leaves a recording alone when only its dates changed. For a replay, every screen that stays up for a quarter of
a second has to appear again; timing is not compared, so delete the `.cast` file to record new pacing. Recording works on Linux and macOS.

The CLI runs unchanged. `CliDataSources` lets the tool answer its DNS and registration questions from `inputs/`, so a
recording needs no network. Use only reserved names (`.example`) and documentation addresses.

## Resolve-Dns

Scenes with `dnsClientX` run their PowerShell text with the released DnsClientX module, against a small DNS server that
the tool starts on `127.0.0.1:5300`. Install the module first with `Install-Module DnsClientX`. The check in CI renders
these recordings but does not record them again, because the module is not built here.

To try a command by hand, start the server with `serve Website` instead of `capture Website`.
