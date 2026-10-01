#!/usr/bin/env python3
"""
Build and maintain an Obsidian knowledge graph for docs-internal/.

The tool:
1. Discovers Markdown documents.
2. Extracts frontmatter and existing wikilinks.
3. Calculates relationships between documents.
4. Writes Obsidian wikilinks into each document.
5. Builds context_graph.json from the resulting graph.

Designed for the Threat Hunter / ArgusProwl documentation vault.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import networkx as nx
import yaml


# ============================================================
# Configuration
# ============================================================

DOCS_DIR = Path("docs-internal")
OUTPUT_FILE = Path("context_graph.json")

RELATED_HEADER = "## Related Documents"
MAX_RELATED_DOCUMENTS = 8

WIKILINK_RE = re.compile(r"\[\[([^\]]+)\]\]")

PHASE_RE = re.compile(
    r"(?:phase[_\s-]*)?(\d+(?:\.\d+)*)",
    re.IGNORECASE,
)


# ============================================================
# Data Models
# ============================================================

@dataclass
class Document:
    """Represents one Markdown document."""

    path: Path
    doc_id: str

    title: str = ""
    doc_type: str = "document"
    status: str = "unknown"

    components: list[str] = field(default_factory=list)

    explicit_related: list[str] = field(default_factory=list)
    wikilinks: list[str] = field(default_factory=list)

    content: str = ""

    phase: str | None = None

    @property
    def filename(self) -> str:
        return self.path.stem


@dataclass
class Relationship:
    """Represents a relationship between two documents."""

    source: str
    target: str
    score: float
    reasons: list[str] = field(default_factory=list)


# ============================================================
# Markdown Parser
# ============================================================

class MarkdownParser:
    """Parses Markdown documents and extracts metadata."""

    def parse(self, path: Path) -> Document:
        content = path.read_text(encoding="utf-8")

        frontmatter, body = self._extract_frontmatter(content)

        doc_id = path.stem

        title = str(
            frontmatter.get("title", doc_id)
        )

        doc_type = str(
            frontmatter.get("type", "document")
        )

        status = str(
            frontmatter.get("status", "unknown")
        )

        components = self._normalize_list(
            frontmatter.get("components", [])
        )

        explicit_related = []

        for key in (
            "related",
            "related_documents",
            "references",
            "depends_on",
            "parent",
        ):
            explicit_related.extend(
                self._normalize_list(frontmatter.get(key, []))
            )

        wikilinks = self._extract_wikilinks(body)

        phase = self._extract_phase(doc_id, title)

        return Document(
            path=path,
            doc_id=doc_id,
            title=title,
            doc_type=doc_type,
            status=status,
            components=components,
            explicit_related=explicit_related,
            wikilinks=wikilinks,
            content=content,
            phase=phase,
        )

    @staticmethod
    def _extract_frontmatter(
        content: str,
    ) -> tuple[dict[str, Any], str]:

        if not content.startswith("---"):
            return {}, content

        match = re.match(
            r"^---\s*\n(.*?)\n---\s*\n?(.*)$",
            content,
            re.DOTALL,
        )

        if not match:
            return {}, content

        raw_frontmatter = match.group(1)
        body = match.group(2)

        try:
            data = yaml.safe_load(raw_frontmatter) or {}

            if not isinstance(data, dict):
                data = {}

            return data, body

        except yaml.YAMLError:
            return {}, body

    @staticmethod
    def _extract_wikilinks(content: str) -> list[str]:
        return [
            match.split("|")[0].strip()
            for match in WIKILINK_RE.findall(content)
        ]

    @staticmethod
    def _normalize_list(value: Any) -> list[str]:

        if value is None:
            return []

        if isinstance(value, list):
            return [
                str(item).strip()
                for item in value
                if item
            ]

        return [str(value).strip()]

    @staticmethod
    def _extract_phase(
        doc_id: str,
        title: str,
    ) -> str | None:

        combined = f"{doc_id} {title}"

        match = PHASE_RE.search(combined)

        if not match:
            return None

        return match.group(1)


# ============================================================
# Document Repository
# ============================================================

class DocumentRepository:
    """Loads and indexes all documents in the vault."""

    def __init__(self, docs_dir: Path):
        self.docs_dir = docs_dir
        self.parser = MarkdownParser()

        self.documents: dict[str, Document] = {}

    def load(self) -> dict[str, Document]:

        if not self.docs_dir.exists():
            raise FileNotFoundError(
                f"Directory not found: {self.docs_dir}"
            )

        for path in self.docs_dir.rglob("*.md"):

            document = self.parser.parse(path)

            self.documents[document.doc_id] = document

        return self.documents


# ============================================================
# Relationship Engine
# ============================================================

class RelationshipEngine:
    """
    Determines which documents should be connected.

    Scoring:
        +10 explicit frontmatter relationship
        +8 same phase
        +6 shared component
        +5 title mentioned in document
        +4 filename mentioned in document
        +3 existing wikilink
    """

    def __init__(
        self,
        documents: dict[str, Document],
    ):
        self.documents = documents

    def build_relationships(self) -> list[Relationship]:

        relationships: list[Relationship] = []

        documents = list(self.documents.values())

        for source in documents:

            candidates = []

            for target in documents:

                if source.doc_id == target.doc_id:
                    continue

                relationship = self._calculate(
                    source,
                    target,
                )

                if relationship.score > 0:
                    candidates.append(relationship)

            candidates.sort(
                key=lambda relation: relation.score,
                reverse=True,
            )

            relationships.extend(
                candidates[:MAX_RELATED_DOCUMENTS]
            )

        return relationships

    def _calculate(
        self,
        source: Document,
        target: Document,
    ) -> Relationship:

        score = 0
        reasons: list[str] = []

        # ----------------------------------------------------
        # Explicit frontmatter relationship
        # ----------------------------------------------------

        target_names = {
            target.doc_id.lower(),
            target.title.lower(),
        }

        explicit_names = {
            item.lower()
            for item in source.explicit_related
        }

        if target_names & explicit_names:

            score += 10
            reasons.append("explicit relationship")

        # ----------------------------------------------------
        # Existing wikilink
        # ----------------------------------------------------

        existing_links = {
            link.lower()
            for link in source.wikilinks
        }

        if target.doc_id.lower() in existing_links:

            score += 3
            reasons.append("existing wikilink")

        # ----------------------------------------------------
        # Same phase
        # ----------------------------------------------------

        if (
            source.phase
            and target.phase
            and source.phase == target.phase
        ):

            score += 8
            reasons.append(
                f"same phase ({source.phase})"
            )

        # ----------------------------------------------------
        # Shared components
        # ----------------------------------------------------

        source_components = {
            self._normalize(component)
            for component in source.components
        }

        target_components = {
            self._normalize(component)
            for component in target.components
        }

        shared_components = (
            source_components & target_components
        )

        if shared_components:

            score += min(
                len(shared_components) * 6,
                18,
            )

            reasons.append(
                "shared components: "
                + ", ".join(sorted(shared_components))
            )

        # ----------------------------------------------------
        # Title mentioned in document
        # ----------------------------------------------------

        searchable_content = self._remove_frontmatter(
            source.content
        )

        searchable_content = self._remove_code_blocks(
            searchable_content
        )

        target_title = target.title.strip()

        if (
            len(target_title) >= 5
            and target_title.lower()
            in searchable_content.lower()
        ):

            score += 5
            reasons.append("title mentioned")

        # ----------------------------------------------------
        # Filename mentioned
        # ----------------------------------------------------

        readable_filename = (
            target.doc_id
            .replace("_", " ")
            .replace("-", " ")
        )

        if (
            len(readable_filename) >= 8
            and readable_filename.lower()
            in searchable_content.lower()
        ):

            score += 4
            reasons.append("filename mentioned")

        return Relationship(
            source=source.doc_id,
            target=target.doc_id,
            score=score,
            reasons=reasons,
        )

    @staticmethod
    def _normalize(value: str) -> str:

        return re.sub(
            r"[^a-z0-9]+",
            "_",
            value.lower(),
        ).strip("_")

    @staticmethod
    def _remove_frontmatter(content: str) -> str:

        if not content.startswith("---"):
            return content

        match = re.match(
            r"^---\s*\n.*?\n---\s*\n?(.*)$",
            content,
            re.DOTALL,
        )

        return match.group(1) if match else content

    @staticmethod
    def _remove_code_blocks(content: str) -> str:

        return re.sub(
            r"```.*?```",
            "",
            content,
            flags=re.DOTALL,
        )


# ============================================================
# Wikilink Writer
# ============================================================

class WikilinkWriter:
    """Writes generated Obsidian wikilinks into documents."""

    def __init__(
        self,
        documents: dict[str, Document],
        relationships: list[Relationship],
    ):

        self.documents = documents
        self.relationships = relationships

    def write(self) -> None:

        grouped = self._group_relationships()

        for doc_id, document in self.documents.items():

            relationships = grouped.get(
                doc_id,
                [],
            )

            if not relationships:
                continue

            self._update_document(
                document,
                relationships,
            )

    def _group_relationships(
        self,
    ) -> dict[str, list[Relationship]]:

        grouped: dict[str, list[Relationship]] = {}

        for relationship in self.relationships:

            grouped.setdefault(
                relationship.source,
                [],
            ).append(relationship)

        return grouped

    def _update_document(
        self,
        document: Document,
        relationships: list[Relationship],
    ):

        content = document.content

        # Remove previously generated section.
        content = self._remove_generated_section(
            content
        )

        links = []

        for relationship in relationships:

            target = self.documents.get(
                relationship.target
            )

            if not target:
                continue

            links.append(
                f"- [[{target.doc_id}]]"
            )

        if not links:
            return

        related_section = (
            f"\n\n{RELATED_HEADER}\n\n"
            + "\n".join(links)
            + "\n"
        )

        content = content.rstrip() + related_section

        document.path.write_text(
            content,
            encoding="utf-8",
        )

    @staticmethod
    def _remove_generated_section(
        content: str,
    ) -> str:

        pattern = (
            rf"\n*{re.escape(RELATED_HEADER)}"
            rf"\s*\n.*?"
            rf"(?=\n#|\Z)"
        )

        return re.sub(
            pattern,
            "",
            content,
            flags=re.DOTALL,
        )


# ============================================================
# Graph Builder
# ============================================================

class KnowledgeGraphBuilder:
    """Builds a NetworkX graph from the documents."""

    def __init__(
        self,
        documents: dict[str, Document],
    ):

        self.documents = documents

    def build(self) -> nx.DiGraph:

        graph = nx.DiGraph()

        # ----------------------------------------------------
        # Nodes
        # ----------------------------------------------------

        for document in self.documents.values():

            graph.add_node(
                document.doc_id,
                title=document.title,
                type=document.doc_type,
                status=document.status,
                phase=document.phase,
                path=str(document.path),
            )

        # ----------------------------------------------------
        # Edges
        # ----------------------------------------------------

        for document in self.documents.values():

            for link in document.wikilinks:

                target = self.documents.get(link)

                if not target:
                    continue

                graph.add_edge(
                    document.doc_id,
                    target.doc_id,
                    relation="REFERENCES",
                )

            # Components
            for component in document.components:

                component_id = (
                    f"component::{component}"
                )

                if not graph.has_node(component_id):

                    graph.add_node(
                        component_id,
                        title=component,
                        type="component",
                    )

                graph.add_edge(
                    document.doc_id,
                    component_id,
                    relation="USES_COMPONENT",
                )

        return graph


# ============================================================
# Application
# ============================================================

class KnowledgeGraphApplication:
    """Coordinates the complete vault indexing workflow."""

    def __init__(
        self,
        docs_dir: Path,
        output_file: Path,
    ):

        self.repository = DocumentRepository(
            docs_dir
        )

        self.output_file = output_file

    def run(self):

        print(
            f"Scanning vault: {DOCS_DIR}"
        )

        documents = self.repository.load()

        print(
            f"Found {len(documents)} Markdown documents."
        )

        # ----------------------------------------------------
        # Find relationships
        # ----------------------------------------------------

        engine = RelationshipEngine(
            documents
        )

        relationships = (
            engine.build_relationships()
        )

        print(
            f"Generated {len(relationships)} "
            "candidate relationships."
        )

        # ----------------------------------------------------
        # Write Wikilinks
        # ----------------------------------------------------

        writer = WikilinkWriter(
            documents,
            relationships,
        )

        writer.write()

        print(
            "Obsidian wikilinks written."
        )

        # ----------------------------------------------------
        # Reload documents
        #
        # Important because WikilinkWriter modified them.
        # ----------------------------------------------------

        documents = self.repository.load()

        # ----------------------------------------------------
        # Build graph
        # ----------------------------------------------------

        builder = KnowledgeGraphBuilder(
            documents
        )

        graph = builder.build()

        data = nx.node_link_data(
            graph
        )

        self.output_file.write_text(
            json.dumps(
                data,
                indent=2,
            ),
            encoding="utf-8",
        )

        print()
        print("======================================")
        print("Knowledge Graph Complete")
        print("======================================")
        print(
            f"Nodes : {graph.number_of_nodes()}"
        )
        print(
            f"Edges : {graph.number_of_edges()}"
        )
        print(
            f"JSON  : {self.output_file}"
        )


# ============================================================
# Entry Point
# ============================================================

def main():

    application = KnowledgeGraphApplication(
        docs_dir=DOCS_DIR,
        output_file=OUTPUT_FILE,
    )

    application.run()


if __name__ == "__main__":
    main()
