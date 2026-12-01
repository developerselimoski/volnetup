import io
import re
from datetime import datetime
from zoneinfo import ZoneInfo

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

TZ = ZoneInfo("Europe/Istanbul")
MAX_ROWS = 20000


def safe_name(s, default="vmmon"):
    s = re.sub(r"[^A-Za-z0-9ÇĞİÖŞÜçğıöşü _.-]+", "", s or "").strip()
    return s[:60] or default


def build(title, headers, rows, sheet="Veri"):
    wb = Workbook()
    ws = wb.active
    ws.title = re.sub(r"[\[\]\*\?/\\:]", "", sheet)[:31] or "Veri"
    ws.append([str(h) for h in headers])
    for c in ws[1]:
        c.font = Font(bold=True, color="FFFFFF")
        c.fill = PatternFill("solid", fgColor="2F6FDF")
        c.alignment = Alignment(vertical="center")
    widths = [len(str(h)) for h in headers]
    decimals = [0] * len(headers)
    for r in rows[:MAX_ROWS]:
        vals = []
        for i, v in enumerate(r[:len(headers)]):
            if isinstance(v, bool):
                v = "Evet" if v else "Hayır"
            elif isinstance(v, (int, float)):
                if isinstance(v, float) and not v.is_integer():
                    decimals[i] = max(decimals[i], min(2, len(repr(v).split(".")[1])))
            elif v is None:
                v = None
            else:
                v = str(v)[:32000]
            vals.append(v)
            if i < len(widths):
                widths[i] = max(widths[i], len(f"{v:,.2f}" if isinstance(v, float) else str(v if v is not None else "")))
        ws.append(vals)
    for i, w in enumerate(widths, start=1):
        ws.column_dimensions[get_column_letter(i)].width = min(60, max(8, w + 2))
        fmt = "#,##0" if not decimals[i - 1] else "#,##0." + "0" * decimals[i - 1]
        for (cell,) in ws.iter_rows(min_row=2, min_col=i, max_col=i):
            if isinstance(cell.value, (int, float)):
                cell.number_format = fmt
    ws.freeze_panes = "A2"
    if rows:
        ws.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{min(len(rows), MAX_ROWS) + 1}"
    wb.properties.title = title
    wb.properties.creator = "VMMON"
    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()


def filename(title):
    return f"{safe_name(title)}-{datetime.now(TZ):%Y%m%d-%H%M}.xlsx"
