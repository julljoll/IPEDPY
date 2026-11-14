"""
Generador de Dictamen e Informe Forense HTML Interactivo Autónomo.
Incluye filtro de búsqueda instantánea en cliente, resumen de categorías,
alertas de spyware (MVT) y verificación de cadena de custodia Argon2id + HMAC-SHA256.
"""

from __future__ import annotations

import html
from pathlib import Path

from ipedpy.core.case import CaseData
from ipedpy.core.item import Item
from ipedpy.integrity.chained_log import CustodyEntry


class HtmlReportGenerator:
    """Genera un archivo HTML5 autónomo y portable para revisión judicial."""

    @classmethod
    def generate(
        cls,
        case_data: CaseData,
        items: list[Item],
        custody_entries: list[CustodyEntry],
        output_html_path: Path,
    ) -> Path:
        output_html_path.parent.mkdir(parents=True, exist_ok=True)
        info = case_data.info
        case_num = html.escape(info.case_number if info else "SIN-NUMERO")
        examiner = html.escape(
            (info.investigator or "No especificado") if info else "No especificado"
        )
        agency = html.escape(
            (info.agency or "Laboratorio Forense Digital")
            if info
            else "Laboratorio Forense Digital"
        )

        rows_html: list[str] = []
        for it in items:
            cats = ", ".join(sorted(it.categories)) or "General"
            labels = ", ".join(it.labels)
            is_threat = "ALERTA_AMENAZA" in it.labels or "HASH_ALERT_HIT" in it.labels
            row_class = "threat-row" if is_threat else ""
            sha_short = (it.hash_sha256[:16] + "...") if it.hash_sha256 else "N/A (Subitem)"
            content_snip = html.escape((it.content or "")[:180])

            rows_html.append(
                f"<tr class='{row_class}'>"
                f"<td>{it.id}</td>"
                f"<td><strong>{html.escape(it.name)}</strong><br><small>{html.escape(it.path)}</small></td>"
                f"<td><span class='badge'>{html.escape(cats)}</span></td>"
                f"<td><code>{html.escape(sha_short)}</code></td>"
                f"<td>{content_snip}</td>"
                f"<td>{html.escape(labels)}</td>"
                f"</tr>"
            )

        custody_html: list[str] = []
        for ce in custody_entries:
            custody_html.append(
                f"<tr>"
                f"<td>{ce.seq}</td>"
                f"<td><code>{html.escape(ce.timestamp_utc)}</code></td>"
                f"<td><strong>{html.escape(ce.event_type)}</strong></td>"
                f"<td>{html.escape(ce.actor)}</td>"
                f"<td><code>{html.escape(ce.entry_hmac[:24])}...</code></td>"
                f"</tr>"
            )

        cat_badges = "".join(
            f"<div class='stat-card'><h3>{count}</h3><p>{html.escape(cat)}</p></div>"
            for cat, count in sorted(case_data.categories.items())
        )

        doc = f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<title>Informe Pericial IPEDPY - Caso {case_num}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #f8fafc; margin: 0; padding: 24px; }}
  header {{ border-bottom: 2px solid #38bdf8; padding-bottom: 16px; margin-bottom: 24px; }}
  h1 {{ margin: 0 0 8px 0; color: #38bdf8; }}
  .meta-grid {{ display: flex; gap: 24px; color: #94a3b8; font-size: 0.95rem; }}
  .stats-row {{ display: flex; flex-wrap: wrap; gap: 12px; margin-bottom: 24px; }}
  .stat-card {{ background: #1e293b; border: 1px solid #334155; padding: 12px 18px; border-radius: 6px; min-width: 140px; }}
  .stat-card h3 {{ margin: 0; font-size: 1.5rem; color: #38bdf8; }}
  .stat-card p {{ margin: 4px 0 0 0; font-size: 0.85rem; color: #cbd5e1; }}
  input[type="search"] {{ width: 100%; padding: 12px; background: #1e293b; border: 1px solid #475569; color: #fff; border-radius: 6px; margin-bottom: 16px; font-size: 1rem; }}
  table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 6px; overflow: hidden; margin-bottom: 32px; }}
  th, td {{ padding: 10px 12px; text-align: left; border-bottom: 1px solid #334155; font-size: 0.9rem; }}
  th {{ background: #0284c7; color: #fff; }}
  .threat-row {{ background: rgba(220, 38, 38, 0.25); }}
  .badge {{ background: #334155; padding: 3px 8px; border-radius: 4px; font-size: 0.8rem; }}
  code {{ color: #38bdf8; }}
</style>
</head>
<body>
<header>
  <h1>Dictamen Forense Digital — IPEDPY v0.2.0 (Argon2id + SHA-256)</h1>
  <div class="meta-grid">
    <div><strong>Expediente:</strong> {case_num}</div>
    <div><strong>Perito Examinador:</strong> {examiner}</div>
    <div><strong>Organismo:</strong> {agency}</div>
    <div><strong>Total Ítems Procesados:</strong> {len(items)}</div>
  </div>
</header>

<section class="stats-row">
  {cat_badges}
</section>

<h2>Evidencia y Artefactos Móviles Extraídos</h2>
<input type="search" id="filterInput" placeholder="Filtrar por nombre, mensaje, teléfono, categoría o hash SHA-256..." onkeyup="filterTable()">
<table id="itemsTable">
  <thead>
    <tr>
      <th>ID</th>
      <th>Nombre / Ruta</th>
      <th>Categoría</th>
      <th>SHA-256</th>
      <th>Contenido / Mensaje Extraído</th>
      <th>Etiquetas</th>
    </tr>
  </thead>
  <tbody>
    {"".join(rows_html)}
  </tbody>
</table>

<h2>Cadena de Custodia Criptográfica (Argon2id + HMAC-SHA256)</h2>
<table>
  <thead>
    <tr>
      <th>Seq</th>
      <th>Marca Temporal UTC</th>
      <th>Evento</th>
      <th>Actor</th>
      <th>Eslabón HMAC-SHA256</th>
    </tr>
  </thead>
  <tbody>
    {"".join(custody_html)}
  </tbody>
</table>

<script>
function filterTable() {{
  const q = document.getElementById('filterInput').value.toLowerCase();
  const rows = document.querySelectorAll('#itemsTable tbody tr');
  rows.forEach(r => {{
    r.style.display = r.innerText.toLowerCase().includes(q) ? '' : 'none';
  }});
}}
</script>
</body>
</html>
"""
        output_html_path.write_text(doc, encoding="utf-8")
        return output_html_path
