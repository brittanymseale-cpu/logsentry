from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from .analyzer import AnalysisResult


def generate_html_report(result: AnalysisResult, log_path: str, output_path: str) -> None:
    """Render the analysis result into an HTML report file."""
    templates_dir = Path(__file__).parent.parent.parent / "templates"
    env = Environment(loader=FileSystemLoader(str(templates_dir)))
    template = env.get_template("report.html.j2")

    html = template.render(result=result, log_path=log_path)

    Path(output_path).write_text(html, encoding="utf-8")
