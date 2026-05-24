from textwrap import wrap


PAGE_WIDTH = 612
PAGE_HEIGHT = 792
LEFT_MARGIN = 50
TOP_MARGIN = 760
LINE_HEIGHT = 16
MAX_LINES_PER_PAGE = 42
WRAP_WIDTH = 88


def _normalize_text(value):
    if value is None or value == "":
        return "N/A"

    text = str(value)
    return text.encode("latin-1", "replace").decode("latin-1")


def _escape_pdf_text(text):
    return (
        text.replace("\\", "\\\\")
        .replace("(", "\\(")
        .replace(")", "\\)")
    )


def _add_wrapped_line(lines, text=""):
    normalized = _normalize_text(text)
    wrapped = wrap(normalized, width=WRAP_WIDTH) or [""]
    lines.extend(wrapped)


def _build_report_lines(report_data):
    lines = ["SecureScan Report", ""]

    metadata = (
        ("Submitted URL", report_data.get("submitted_url")),
        ("Final URL", report_data.get("final_url")),
        ("HTTP Status", report_data.get("status_code")),
        ("Security Score", f"{report_data.get('security_score', 'N/A')}/100"),
        ("Severity", report_data.get("security_severity")),
        ("Findings Count", report_data.get("findings_count")),
    )

    for label, value in metadata:
        _add_wrapped_line(lines, f"{label}: {_normalize_text(value)}")

    lines.append("")
    lines.append("Security Header Results")
    lines.append("Header | Status | Risk Level")
    for result in report_data.get("header_results", []):
        _add_wrapped_line(
            lines,
            f"{result['header']} | {result['status']} | {result['risk_level']}",
        )

    if not report_data.get("header_results"):
        lines.append("No security header results available.")

    lines.append("")
    lines.append("Network Scan Results")
    lines.append("Port | Service | Status")
    for result in report_data.get("port_results", []):
        _add_wrapped_line(
            lines,
            f"{result['port']} | {result['service']} | {result['status']}",
        )

    if not report_data.get("port_results"):
        lines.append("No network scan results available.")

    lines.append("")
    lines.append("Vulnerability Analysis")
    lines.append("Vulnerability | Severity | Recommendation")
    for result in report_data.get("vulnerability_results", []):
        _add_wrapped_line(
            lines,
            f"{result['name']} | {result['severity']} | {result['recommendation']}",
        )
        _add_wrapped_line(lines, f"Description: {result['description']}")

    if not report_data.get("vulnerability_results"):
        lines.append("No vulnerability findings detected.")

    return lines


def _paginate_lines(lines):
    pages = []
    for index in range(0, len(lines), MAX_LINES_PER_PAGE):
        pages.append(lines[index:index + MAX_LINES_PER_PAGE])
    return pages or [["SecureScan Report", "No report data available."]]


def _build_content_stream(page_lines):
    commands = [
        "BT",
        "/F1 12 Tf",
        f"1 0 0 1 {LEFT_MARGIN} {TOP_MARGIN} Tm",
        f"{LINE_HEIGHT} TL",
    ]

    for index, line in enumerate(page_lines):
        if index > 0:
            commands.append("T*")
        commands.append(f"({_escape_pdf_text(line)}) Tj")

    commands.append("ET")
    return "\n".join(commands)


def generate_pdf_report(report_data):
    report_lines = _build_report_lines(report_data)
    page_contents = [_build_content_stream(page) for page in _paginate_lines(report_lines)]

    total_pages = len(page_contents)
    catalog_id = 1
    pages_id = 2
    font_id = 3
    content_ids = [4 + (index * 2) for index in range(total_pages)]
    page_ids = [5 + (index * 2) for index in range(total_pages)]

    objects = {
        catalog_id: f"<< /Type /Catalog /Pages {pages_id} 0 R >>",
        pages_id: (
            f"<< /Type /Pages /Count {total_pages} /Kids "
            f"[{' '.join(f'{page_id} 0 R' for page_id in page_ids)}] >>"
        ),
        font_id: "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    }

    for index, content in enumerate(page_contents):
        content_bytes = content.encode("latin-1", "replace")
        content_id = content_ids[index]
        page_id = page_ids[index]

        objects[content_id] = (
            f"<< /Length {len(content_bytes)} >>\n"
            f"stream\n{content}\nendstream"
        )
        objects[page_id] = (
            f"<< /Type /Page /Parent {pages_id} 0 R "
            f"/MediaBox [0 0 {PAGE_WIDTH} {PAGE_HEIGHT}] "
            f"/Resources << /Font << /F1 {font_id} 0 R >> >> "
            f"/Contents {content_id} 0 R >>"
        )

    max_object_id = max(objects)
    output = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = {}

    for object_id in range(1, max_object_id + 1):
        offsets[object_id] = len(output)
        object_body = f"{object_id} 0 obj\n{objects[object_id]}\nendobj\n"
        output.extend(object_body.encode("latin-1", "replace"))

    xref_offset = len(output)
    output.extend(f"xref\n0 {max_object_id + 1}\n".encode("latin-1"))
    output.extend(b"0000000000 65535 f \n")

    for object_id in range(1, max_object_id + 1):
        output.extend(f"{offsets[object_id]:010d} 00000 n \n".encode("latin-1"))

    trailer = (
        f"trailer\n<< /Size {max_object_id + 1} /Root {catalog_id} 0 R >>\n"
        f"startxref\n{xref_offset}\n%%EOF"
    )
    output.extend(trailer.encode("latin-1"))

    return bytes(output)
