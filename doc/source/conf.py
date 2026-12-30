# Configuration file for the Sphinx documentation builder.
#
# For the full list of built-in configuration values, see the documentation:
# https://www.sphinx-doc.org/en/master/usage/configuration.html

# -- Project information -----------------------------------------------------
# https://www.sphinx-doc.org/en/master/usage/configuration.html#project-information

from pathlib import Path

project = 'sdv-sec-util'
copyright = '2026, Uwe'
author = 'Uwe'
release = '0.1.0'

# -- General configuration ---------------------------------------------------
# https://www.sphinx-doc.org/en/master/usage/configuration.html#general-configuration

extensions = [
	"sphinxcontrib.waterloo_docstrings",
	]

templates_path = ['_templates']
exclude_patterns = []



# -- Options for HTML output -------------------------------------------------
# https://www.sphinx-doc.org/en/master/usage/configuration.html#options-for-html-output

html_theme = 'alabaster'
html_static_path = ['_static']

html_css_files = [
        # other project stylesheets
        "waterloo_alabaster.css",
        ]

wtrl_basedirs = [
        str(Path(__file__).resolve().parents[2] / "src"),
        ]

html_favicon = "_static/favicon.ico"

from docutils import nodes
from sphinx.transforms import SphinxTransform

class TableToNestedListTransform(SphinxTransform):
    default_priority = 800

    def apply(self):
        # Nur beim Markdown-Build ausführen (HTML/PDF bleiben unverändert)
        if self.app.builder.name != "markdown":
            return

        for table in list(self.document.findall(nodes.table)):
            tgroup = table.next_node(nodes.tgroup)
            if not tgroup:
                continue

            # 1. Spaltenüberschriften (thead) auslesen
            headers = []
            thead = tgroup.next_node(nodes.thead)
            if thead:
                header_row = thead.next_node(nodes.row)
                if header_row:
                    headers = [entry.astext().strip() for entry in header_row.findall(nodes.entry)]

            # 2. Tabellenzeilen (tbody) in verschachtelte Listen umbauen
            tbody = tgroup.next_node(nodes.tbody)
            if not tbody:
                continue

            outer_list = nodes.bullet_list()
            for row_idx, row in enumerate(tbody.findall(nodes.row), start=1):
                row_item = nodes.list_item()
                row_item += nodes.paragraph(text=f"Row {row_idx}")
                
                inner_list = nodes.bullet_list()
                for col_idx, entry in enumerate(row.findall(nodes.entry)):
                    cell_item = nodes.list_item()
                    para = nodes.paragraph()
                    
                    # Spaltenname fett voranstellen, falls vorhanden
                    if col_idx < len(headers) and headers[col_idx]:
                        para += nodes.strong(text=f"{headers[col_idx]}: ")
                    
                    # Bestehende Absätze/Formatierungen der Zelle übernehmen
                    for child in entry.children:
                        if isinstance(child, nodes.paragraph):
                            para.extend(child.children)
                        else:
                            cell_item += child.deepcopy()
                    
                    if len(para.children) > 0:
                        cell_item.insert(0, para)
                    inner_list += cell_item

                row_item += inner_list
                outer_list += row_item

            # Tabelle im Dokumentenbaum durch die Liste ersetzen
            table.replace_self(outer_list)

def setup(app):
    app.add_transform(TableToNestedListTransform)
