import click
from rich.console import Console
from rich.table import Table
from src.core import AuditEngine

console = Console()

@click.group()
def cli():
    """KubeGuard: K8s Audit Forensic Tool"""
    pass

@cli.command()
@click.option('--file', help='Path to Kubernetes audit JSON log file', required=True)
@click.option('--min-risk', default=0, help='Minimum risk score to display')
def analyze(file, min_risk):
    """Analyze a log file for security threats"""
    engine = AuditEngine("config.example.yaml")
    findings = engine.process_file(file)
    
    table = Table(title=f"KubeGuard Security Analysis: {file}")
    table.add_column("Timestamp", style="cyan")
    table.add_column("User", style="magenta")
    table.add_column("Risk", style="red")
    table.add_column("Reason", style="yellow")

    sorted_findings = sorted(findings, key=lambda x: x['score'], reverse=True)
    for f in sorted_findings:
        if f['score'] >= min_risk:
            table.add_row(f['timestamp'], f['user'], str(f['score']), f['reasons'])

    console.print(table)

if __name__ == "__main__":
    cli()