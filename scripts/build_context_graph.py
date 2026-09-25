#!/usr/bin/env python3
"""
Build a JSON knowledge graph from Obsidian markdown files in docs-internal/.
"""

import os
import re
import json
import yaml
from pathlib import Path
import networkx as nx

DOCS_DIR = Path("docs-internal")
OUTPUT_FILE = "context_graph.json"
WIKILINK_RE = re.compile(r'\[\[(.*?)\]\]')

def parse_markdown_file(filepath):
    """Parse markdown file to extract frontmatter and wikilinks."""
    with open(filepath, 'r', encoding='utf-8') as f:
        content = f.read()

    frontmatter = {}
    body = content

    # Simple frontmatter extraction (PyYAML)
    if content.startswith('---'):
        parts = content.split('---', 3)
        if len(parts) >= 3:
            try:
                frontmatter = yaml.safe_load(parts[1]) or {}
                body = parts[2]
            except yaml.YAMLError:
                pass

    # Extract wikilinks from body
    links = WIKILINK_RE.findall(body)

    return frontmatter, links

def build_graph():
    G = nx.DiGraph()

    if not DOCS_DIR.exists():
        print(f"Directory {DOCS_DIR} not found.")
        return G

    # Iterate over all .md files in the docs-internal directory
    for path in DOCS_DIR.rglob("*.md"):
        # Use filename without extension as node ID
        doc_id = path.stem

        frontmatter, links = parse_markdown_file(path)

        # Determine attributes
        title = frontmatter.get("title", doc_id)
        doc_type = frontmatter.get("type", "document")
        status = frontmatter.get("status", "unknown")

        # Add document node
        G.add_node(doc_id, title=title, type=doc_type, status=status)

        # Handle components
        components = frontmatter.get("components", [])
        if not isinstance(components, list):
            components = [components] if components else []

        for comp in components:
            if comp:
                comp_str = str(comp)
                if not G.has_node(comp_str):
                    G.add_node(comp_str, type="component", title=comp_str)
                G.add_edge(doc_id, comp_str, relation="USES_COMPONENT")

        # Handle wikilinks
        for link in links:
            # Handle aliases in Obsidian links like [[Actual Page|Alias]]
            target = link.split('|')[0].strip()
            if target:
                G.add_edge(doc_id, target, relation="REFERENCES")

    return G

def main():
    print(f"Building context graph from '{DOCS_DIR}'...")
    G = build_graph()

    data = nx.node_link_data(G)

    with open(OUTPUT_FILE, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2)

    print(f"Graph with {G.number_of_nodes()} nodes and {G.number_of_edges()} edges written to '{OUTPUT_FILE}'")

if __name__ == "__main__":
    main()
