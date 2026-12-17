
"""
SecurePass - Professional Terminal Password Security Tool

Features:
1. Password Strength Checker
2. Strong Password Recommendations
3. Secure Password Generator
4. Security Report
5. About SecurePass
6. Exit

Password analysis is performed locally.
Entered passwords are not intentionally stored in files.
"""

import getpass
import sys

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.align import Align
from rich.rule import Rule
from rich import box

from core.analyzer import analyze_password
from core.password_generator import (
    generate_password,
    validate_generated_password,
)


# --------------------------------------------------
# TERMINAL CONFIGURATION
# --------------------------------------------------

console = Console()
last_analysis_report = None


# --------------------------------------------------
# APPLICATION BANNER
# --------------------------------------------------

def display_banner():

    console.clear()

    banner = Text()

    banner.append("  ____                          ____\n", style="bold cyan")
    banner.append(" / ___|  ___  ___ _   _ _ __ ___|  _ \\ __ _ ___ ___\n", style="bold cyan")
    banner.append(" \\___ \\ / _ \\/ __| | | | '__/ _ \\ |_) / _` / __/ __|\n", style="bold blue")
    banner.append("  ___) |  __/ (__| |_| | | |  __/  __/ (_| \\__ \\__ \\\n", style="bold blue")
    banner.append(" |____/ \\___|\\___|\\__,_|_|  \\___|_|   \\__,_|___/___/\n", style="bold cyan")

    banner.append("\n       PASSWORD SECURITY TOOL", style="bold white")
    banner.append("\n       Analyze • Detect • Improve", style="dim cyan")

    console.print(
        Panel(
            Align.center(banner),
            border_style="cyan",
            box=box.DOUBLE,
            padding=(1, 2),
        )
    )


# --------------------------------------------------
# APPLICATION INFORMATION
# --------------------------------------------------

def display_information():

    info = Table.grid(padding=(0, 2))

    info.add_column(style="bold cyan")
    info.add_column(style="white")

    info.add_row("Project", "SecurePass")
    info.add_row("Module", "Password Security")
    info.add_row("Version", "1.0")
    info.add_row("Platform", "Parrot Security OS")
    info.add_row("Privacy", "Local password analysis")

    console.print(
        Panel(
            info,
            title="[bold cyan]SYSTEM INFORMATION[/bold cyan]",
            border_style="blue",
        )
    )


# --------------------------------------------------
# MAIN MENU
# --------------------------------------------------

def display_menu():

    console.print(
        Rule("[bold cyan]SECUREPASS MAIN MENU[/bold cyan]")
    )

    menu = Table(
        box=box.ROUNDED,
        border_style="cyan",
        show_header=False,
        padding=(0, 2),
    )

    menu.add_column("Option", style="bold cyan", width=10)
    menu.add_column("Feature", style="white")

    menu.add_row("1", "Password Strength Checker")
    menu.add_row("2", "Strong Password Recommendations")
    menu.add_row("3", "Secure Password Generator")
    menu.add_row("4", "Security Report")
    menu.add_row("5", "About SecurePass")
    menu.add_row("6", "Exit")

    console.print(menu)


# --------------------------------------------------
# PASSWORD INPUT
# --------------------------------------------------

def get_password_input():

    console.print(
        Panel(
            "[bold cyan]Enter a password for security analysis.[/bold cyan]\n\n"
            "[white]Your input will remain hidden while typing.[/white]\n"
            "[dim]Use dummy passwords for testing. Never enter real personal passwords.[/dim]",
            title="[bold white]PASSWORD INPUT[/bold white]",
            border_style="cyan",
        )
    )

    try:
        return getpass.getpass("  [SecurePass] Enter password: ")

    except (EOFError, KeyboardInterrupt):
        console.print("\n[yellow]Input cancelled.[/yellow]")
        return None


# --------------------------------------------------
# PASSWORD STRENGTH METER
# --------------------------------------------------

def display_strength(score, strength):

    colors = {
        0: "red",
        1: "red",
        2: "yellow",
        3: "green",
        4: "bright_green",
    }

    color = colors.get(score, "white")

    filled = score * 5
    empty = 20 - filled

    meter = Text()
    meter.append("█" * filled, style=f"bold {color}")
    meter.append("░" * empty, style="dim white")

    console.print(
        Panel(
            Align.center(
                Text.assemble(
                    (f"{strength}\n", f"bold {color}"),
                    (f"Score: {score}/4\n\n", "bold white"),
                    meter,
                )
            ),
            title="[bold cyan]PASSWORD STRENGTH[/bold cyan]",
            border_style=color,
            padding=(1, 2),
        )
    )


# --------------------------------------------------
# CHARACTER ANALYSIS
# --------------------------------------------------

def display_character_analysis(data):

    table = Table(
        title="CHARACTER ANALYSIS",
        box=box.ROUNDED,
        border_style="cyan",
        header_style="bold cyan",
    )

    table.add_column("Security Check")
    table.add_column("Result", justify="center")
    table.add_column("Status", justify="center")

    checks = [
        ("Lowercase letters", "lowercase"),
        ("Uppercase letters", "uppercase"),
        ("Numbers", "digits"),
        ("Special characters", "special_characters"),
        ("Whitespace", "whitespace"),
    ]

    for label, key in checks:

        detected = data.get(key, False)

        if detected:
            result = "Detected"
            status = "[green]YES[/green]"
        else:
            result = "Not detected"
            status = "[yellow]NO[/yellow]"

        table.add_row(label, result, status)

    table.add_row(
        "Character types",
        str(data.get("character_types", 0)),
        "[cyan]INFO[/cyan]",
    )

    console.print(table)


# --------------------------------------------------
# PASSWORD PATTERN ANALYSIS
# --------------------------------------------------

def display_pattern_analysis(data):

    table = Table(
        title="PASSWORD WEAKNESS DETECTION",
        box=box.ROUNDED,
        border_style="blue",
        header_style="bold cyan",
    )

    table.add_column("Detected Pattern")
    table.add_column("Result", justify="center")

    checks = [
        ("Repeated characters", "repeated_characters"),
        ("Sequential patterns", "sequential_patterns"),
        ("Keyboard patterns", "keyboard_patterns"),
        ("Common password", "common_password"),
    ]

    for label, key in checks:

        detected = data.get(key, False)

        if detected:
            result = "[bold red]DETECTED[/bold red]"
        else:
            result = "[green]NOT DETECTED[/green]"

        table.add_row(label, result)

    console.print(table)


# --------------------------------------------------
# SECURITY FINDINGS
# --------------------------------------------------

def display_findings(findings):

    console.print(
        Rule("[bold cyan]SECURITY FINDINGS[/bold cyan]")
    )

    if not findings:
        console.print(
            Panel(
                "[bold green]No weaknesses detected by the configured checks.[/bold green]",
                border_style="green",
            )
        )
        return

    severity_colors = {
        "critical": "bold red",
        "high": "red",
        "medium": "yellow",
        "low": "cyan",
    }

    for finding in findings:

        severity = finding.get("severity", "low")
        color = severity_colors.get(severity, "white")

        content = Text()

        content.append(
            finding.get("title", "Security finding") + "\n",
            style="bold white",
        )

        content.append(
            finding.get("explanation", "") + "\n\n",
            style="white",
        )

        content.append(
            "Recommendation: ",
            style="bold cyan",
        )

        content.append(
            finding.get("recommendation", ""),
            style="white",
        )

        console.print(
            Panel(
                content,
                title=f"[{color}]{severity.upper()}[/{color}]",
                border_style=color,
                padding=(0, 1),
            )
        )


# --------------------------------------------------
# RECOMMENDATIONS DISPLAY
# --------------------------------------------------

def display_recommendations(recommendation_report):

    recommendations = recommendation_report.get(
        "recommendations", []
    )

    console.print(
        Rule("[bold cyan]STRONG PASSWORD RECOMMENDATIONS[/bold cyan]")
    )

    if not recommendations:
        console.print("[green]No additional recommendations.[/green]")
        return

    table = Table(
        box=box.ROUNDED,
        border_style="green",
        header_style="bold green",
    )

    table.add_column("No.", style="cyan", width=5)
    table.add_column("Recommendation", style="white")

    for index, recommendation in enumerate(recommendations, start=1):
        table.add_row(str(index), recommendation)

    console.print(table)


# --------------------------------------------------
# COMPLETE ANALYSIS REPORT
# --------------------------------------------------

def display_analysis_report(report):

    recommendation_report = report["recommendation_report"]

    console.print()

    display_strength(
        report["zxcvbn_score"],
        report["strength"],
    )

    metrics = Table(
        title="PASSWORD SECURITY METRICS",
        box=box.ROUNDED,
        border_style="cyan",
    )

    metrics.add_column("Metric", style="cyan")
    metrics.add_column("Value", style="white")

    metrics.add_row(
        "Password length",
        str(report["password_length"]),
    )

    metrics.add_row(
        "Theoretical entropy estimate",
        f'{report["entropy_bits"]} bits',
    )

    metrics.add_row(
        "Estimated crack time",
        str(report["estimated_crack_time"]),
    )

    metrics.add_row(
        "zxcvbn score",
        f'{report["zxcvbn_score"]}/4',
    )

    metrics.add_row(
        "Total findings",
        str(recommendation_report["total_findings"]),
    )

    console.print(metrics)

    display_character_analysis(report["character_analysis"])

    display_pattern_analysis(report["pattern_analysis"])

    display_findings(recommendation_report["findings"])

    display_recommendations(recommendation_report)

    console.print(
        Panel(
            recommendation_report["summary"],
            title="[bold cyan]FINAL SECURITY ASSESSMENT[/bold cyan]",
            border_style="cyan",
            padding=1,
        )
    )


# --------------------------------------------------
# PASSWORD STRENGTH CHECKER
# --------------------------------------------------

def password_strength_checker():

    global last_analysis_report

    password = get_password_input()

    if password is None:
        return

    if not password:
        console.print("[bold red]Password cannot be empty.[/bold red]")
        return

    try:
        with console.status(
            "[bold cyan]Analyzing password security...",
            spinner="dots",
        ):
            report = analyze_password(password)

        # Do not retain the entered password in the CLI.
        password = None

        last_analysis_report = report

        console.print(
            "\n[bold green]Analysis completed successfully![/bold green]"
        )

        display_analysis_report(report)

    except (TypeError, ValueError) as error:
        password = None
        console.print(f"\n[bold red]Analysis error: {error}[/bold red]")

    except Exception:
        password = None
        console.print(
            "\n[bold red]Unexpected analysis error occurred.[/bold red]"
        )
        console.print(
            "[yellow]Check your project modules and configuration.[/yellow]"
        )


# --------------------------------------------------
# STRONG PASSWORD RECOMMENDATIONS
# --------------------------------------------------

def password_recommendation_tool():

    password = get_password_input()

    if password is None:
        return

    if not password:
        console.print("[bold red]Password cannot be empty.[/bold red]")
        return

    try:
        with console.status(
            "[bold cyan]Generating security recommendations...",
            spinner="dots",
        ):
            report = analyze_password(password)

        password = None

        recommendation_report = report["recommendation_report"]

        console.print(
            Panel(
                f"Strength: {recommendation_report['strength']}\n"
                f"Score: {recommendation_report['score']}/4\n"
                f"Findings: {recommendation_report['total_findings']}",
                title="[bold cyan]PASSWORD ASSESSMENT[/bold cyan]",
                border_style="cyan",
            )
        )

        display_findings(recommendation_report["findings"])
        display_recommendations(recommendation_report)

    except Exception:
        password = None
        console.print(
            "[bold red]Unable to generate recommendations.[/bold red]"
        )


# --------------------------------------------------
# SECURE PASSWORD GENERATOR
# --------------------------------------------------

def ask_yes_no(question, default=True):

    default_text = "Y/n" if default else "y/N"

    while True:

        answer = console.input(
            f"[cyan]{question} ({default_text}): [/cyan]"
        ).strip().lower()

        if not answer:
            return default

        if answer in ("y", "yes"):
            return True

        if answer in ("n", "no"):
            return False

        console.print("[yellow]Please enter yes or no.[/yellow]")


def password_generator_tool():

    console.print(
        Panel(
            "[bold cyan]Generate a cryptographically secure password.[/bold cyan]\n"
            "[dim]Generated passwords are not saved by SecurePass.[/dim]",
            title="[bold white]PASSWORD GENERATOR[/bold white]",
            border_style="cyan",
        )
    )

    try:
        length_input = console.input(
            "\n[cyan]Enter password length (8-128) [20]: [/cyan]"
        ).strip()

        length = int(length_input) if length_input else 20

        use_uppercase = ask_yes_no("Include uppercase letters?", True)
        use_lowercase = ask_yes_no("Include lowercase letters?", True)
        use_digits = ask_yes_no("Include numbers?", True)
        use_symbols = ask_yes_no("Include special characters?", True)

        with console.status(
            "[bold cyan]Generating secure password...",
            spinner="dots",
        ):

            password = generate_password(
                length=length,
                use_uppercase=use_uppercase,
                use_lowercase=use_lowercase,
                use_digits=use_digits,
                use_symbols=use_symbols,
            )

        if not validate_generated_password(
            password,
            use_uppercase=use_uppercase,
            use_lowercase=use_lowercase,
            use_digits=use_digits,
            use_symbols=use_symbols,
        ):
            raise ValueError("Generated password failed validation.")

        console.print(
            Panel(
                Text(password, style="bold green"),
                title="[bold green]GENERATED PASSWORD[/bold green]",
                border_style="green",
                padding=(1, 2),
            )
        )

        console.print(
            "[yellow]Security notice: This password is visible on your terminal. "
            "Avoid generating it while sharing your screen or recording.[/yellow]"
        )

        console.print(
            "[dim]SecurePass does not save this generated password.[/dim]"
        )

        password = None

    except (ValueError, TypeError) as error:
        console.print(f"\n[bold red]Generator error: {error}[/bold red]")

    except KeyboardInterrupt:
        console.print("\n[yellow]Password generation cancelled.[/yellow]")


# --------------------------------------------------
# SECURITY REPORT
# --------------------------------------------------

def display_security_report():

    if last_analysis_report is None:

        console.print(
            Panel(
                "[yellow]No analysis report is available yet.\n\n"
                "First use Password Strength Checker to analyze a test password.[/yellow]",
                title="[bold cyan]SECURITY REPORT[/bold cyan]",
                border_style="yellow",
            )
        )
        return

    report = last_analysis_report
    recommendation_report = report["recommendation_report"]

    table = Table(
        title="LATEST PASSWORD SECURITY REPORT",
        box=box.ROUNDED,
        border_style="cyan",
    )

    table.add_column("Report Item", style="cyan")
    table.add_column("Result", style="white")

    table.add_row("Strength", str(report["strength"]))
    table.add_row("Score", f'{report["zxcvbn_score"]}/4')
    table.add_row("Password length", str(report["password_length"]))
    table.add_row("Entropy estimate", f'{report["entropy_bits"]} bits')
    table.add_row("Estimated crack time", str(report["estimated_crack_time"]))
    table.add_row("Total findings", str(recommendation_report["total_findings"]))

    console.print(table)

    display_findings(recommendation_report["findings"])

    console.print(
        Panel(
            recommendation_report["summary"],
            title="[bold cyan]REPORT SUMMARY[/bold cyan]",
            border_style="cyan",
        )
    )

    console.print(
        "[dim]This report is held in memory for the current session only. "
        "The entered password is not included.[/dim]"
    )


# --------------------------------------------------
# ABOUT SECUREPASS
# --------------------------------------------------

def about_securepass():

    about = (
        "[bold cyan]SecurePass[/bold cyan] is a Python-based "
        "password security assessment tool.\n\n"
        "[bold white]Main capabilities:[/bold white]\n"
        "• Password strength analysis using zxcvbn\n"
        "• Character and pattern detection\n"
        "• Security findings and recommendations\n"
        "• Cryptographically secure password generation\n"
        "• Terminal-based security reporting\n\n"
        "[bold white]Technologies:[/bold white]\n"
        "• Python\n"
        "• Rich\n"
        "• zxcvbn\n"
        "• Python secrets module\n\n"
        "[dim]Developed as a cybersecurity learning project.[/dim]"
    )

    console.print(
        Panel(
            about,
            title="[bold cyan]ABOUT SECUREPASS[/bold cyan]",
            border_style="cyan",
            padding=(1, 2),
        )
    )


# --------------------------------------------------
# MAIN APPLICATION
# --------------------------------------------------

def main():

    display_banner()
    display_information()

    while True:

        display_menu()

        choice = console.input(
            "\n[bold cyan]Select an option (1-6): [/bold cyan]"
        ).strip()

        console.print()

        if choice == "1":

            password_strength_checker()

        elif choice == "2":

            password_recommendation_tool()

        elif choice == "3":

            password_generator_tool()

        elif choice == "4":

            display_security_report()

        elif choice == "5":

            about_securepass()

        elif choice == "6":

            console.print(
                Panel(
                    Align.center(
                        "[bold cyan]Thank you for using SecurePass![/bold cyan]\n"
                        "[dim]Analyze • Detect • Improve[/dim]"
                    ),
                    border_style="cyan",
                )
            )

            break

        else:

            console.print(
                "[bold red]Invalid option. Please select a number from 1 to 6.[/bold red]"
            )

        console.print()


# --------------------------------------------------
# APPLICATION ENTRY POINT
# --------------------------------------------------

if __name__ == "__main__":

    try:
        main()

    except KeyboardInterrupt:
        console.print("\n[yellow]SecurePass terminated by user.[/yellow]")
        sys.exit(0)
