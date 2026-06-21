"""safe-pip CLI v1.0"""

from __future__ import annotations

import json
import sys

import click
from rich.console import Console
from rich.panel import Panel

from safe_pip import __version__
from safe_pip.scanner import scan

console = Console()


def _color(score: int) -> str:
    if score >= 66: return "red"
    if score >= 31: return "yellow"
    return "green"


def _print_result(result: dict, output: str) -> None:
    pkg   = result.get("package", "?")
    pypi  = result.get("pypi") or {}
    ai    = result.get("ai", {})
    score = ai.get("score", 0)
    verdict  = ai.get("verdict", "LOW")
    decision = ai.get("decision", "INSTALL")
    elapsed  = result.get("elapsed", 0)

    if output == "json":
        out = {
            "package":  pkg,
            "version":  pypi.get("version"),
            "score":    score,
            "verdict":  verdict,
            "decision": decision,
            "findings": ai.get("findings", []),
            "analysis": ai.get("analysis", ""),
            "elapsed":  elapsed,
        }
        print(json.dumps(out, indent=2))
        return

    sc_color  = _color(score)
    dec_icon  = "✓" if decision == "INSTALL" else ("⚠" if decision == "WARN" else "✕")
    dec_color = "green" if decision == "INSTALL" else ("yellow" if decision == "WARN" else "red")

    console.print()
    console.print(
        f"  [bold white]{pkg}[/bold white] "
        f"[dim]v{pypi.get('version', '?')}[/dim]  "
        f"[{sc_color}]score {score}/100[/{sc_color}]  "
        f"[{dec_color}]{verdict}[/{dec_color}]  "
        f"[bold {dec_color}]{dec_icon} {decision}[/bold {dec_color}]"
        f"  [dim]{elapsed}s[/dim]"
    )

    facts = []
    if pypi.get("author") and pypi.get("author") != "unknown":
        facts.append(f"author: {pypi['author']}")
    if pypi.get("release_count"):
        facts.append(f"releases: {pypi['release_count']}")
    if facts:
        console.print("  " + "  ·  ".join(facts))

    console.print()
    for f in ai.get("findings", []):
        lv = f.get("level", "low")
        lc = "red" if lv == "high" else ("yellow" if lv == "medium" else "dim")
        console.print(f"  [{lc}]●[/{lc}] [dim]{f.get('category', '')}[/dim]  {f.get('text', '')}")

    if ai.get("analysis"):
        console.print()
        console.print(f"  [dim]{ai['analysis']}[/dim]")

    if ai.get("decision_reason"):
        from rich.markup import escape
        console.print()
        console.print(
            f"  Decision: [{dec_color}]{dec_icon} {decision}[/{dec_color}]"
            f"  [dim]{escape(ai['decision_reason'])}[/dim]"
        )
    console.print()


@click.group()
@click.version_option(__version__, prog_name="safe-pip")
def main():
    """safe-pip — Python package security scanner."""
    pass


@main.command("scan")
@click.argument("package")
@click.option("--json", "output", flag_value="json", help="JSON output.")
@click.option("--plain", "output", flag_value="plain", help="Plain text output.")
@click.option("--output", "output", default="rich", help="Output format.")
@click.option("--fail-on", default="high",
              type=click.Choice(["warn", "high"]),
              help="Exit 1 if verdict meets or exceeds this level.")
def scan_cmd(package, output, fail_on):
    """Scan a Python package for security risks."""
    if output != "json":
        console.print()
        console.print("[bold]safe-pip[/bold] — Python package security scanner")
        console.print("─" * 70)
        api_key = __import__("os").environ.get("ANTHROPIC_API_KEY", "")
        engine = "Claude AI" if api_key else "local rule-based scorer  (set ANTHROPIC_API_KEY to use Claude AI)"
        console.print(f"\nEngine: {engine}\n")

    def progress(stage, detail=""):
        pass  # v1.0: silent progress

    try:
        result = scan(package, progress_cb=progress)
    except Exception as e:
        console.print(f"[red]Error scanning {package}: {e}[/red]")
        sys.exit(1)

    _print_result(result, output or "rich")

    # Exit code
    verdict = result.get("ai", {}).get("verdict", "LOW")
    levels = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
    thresholds = {"warn": 1, "high": 2}
    if levels.get(verdict, 0) >= thresholds.get(fail_on, 2):
        if result.get("ai", {}).get("decision") != "INSTALL":
            sys.exit(1)


if __name__ == "__main__":
    main()
