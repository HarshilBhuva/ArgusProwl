#!/usr/bin/env python3
"""
ChatGPT Project Packager
------------------------
Interactive project packager for sending selected parts of a codebase to ChatGPT.

Usage:
    ./pack
    python3 pack_for_chatgpt.py

Paste a Markdown/natural-language request. The packager:
  - extracts explicit paths
  - resolves vague requirements by searching filenames and source content
  - discovers related tests
  - includes nearby imports/dependencies for selected Python files
  - excludes secrets, VCS/build/cache/vendor directories
  - writes a manifest and project tree into the ZIP
  - deletes ONLY packages created by this tool after 10 minutes
"""

from __future__ import annotations

import argparse
import fnmatch
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import zipfile

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Iterable


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

DEFAULT_EXCLUDED_DIRS = {
    ".git", ".hg", ".svn",
    ".venv", "venv", "env",
    "node_modules",
    "dist", "build", "coverage",
    "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    ".tox", ".nox",
    ".idea", ".vscode",
    ".next", ".nuxt",
    ".cache",
}

DEFAULT_EXCLUDED_PATTERNS = {
    "*.pyc", "*.pyo", "*.so", "*.dll", "*.exe", "*.bin",
    "*.o", "*.a",
    "*.log", "*.tmp", "*.cache",
    ".env", ".env.*",
    "*.pem", "*.key", "*.crt", "*.cer", "*.p12", "*.pfx",
    "id_rsa", "id_rsa.*",
}

TEXT_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".vue", ".svelte",
    ".html", ".css", ".scss", ".sass",
    ".json", ".yaml", ".yml", ".toml", ".ini",
    ".md", ".txt", ".rst",
    ".sql", ".sh", ".bash",
}

MAX_TEXT_FILE_BYTES = 2 * 1024 * 1024
MAX_SCAN_FILE_BYTES = 5 * 1024 * 1024

# These are intentionally conservative. They prevent common accidental
# credential leaks without pretending that static scanning catches everything.
SECRET_PATTERNS = [
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    re.compile(r"(?i)\baws_secret_access_key\s*=\s*['\"]?[A-Za-z0-9/+=]{20,}"),
    re.compile(r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*['\"][^'\"]{12,}['\"]"),
    re.compile(r"(?i)\b(?:password|passwd|pwd)\s*[:=]\s*['\"][^'\"]{8,}['\"]"),
    re.compile(r"(?i)\bgithub_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"(?i)\bghp_[A-Za-z0-9]{20,}"),
]


@dataclass
class Config:
    root: Path
    output_dir: Path
    cleanup_seconds: int = 600
    dependency_depth: int = 1
    max_discovery_files: int = 250

    excluded_dirs: set[str] = field(
        default_factory=lambda: set(DEFAULT_EXCLUDED_DIRS)
    )
    excluded_patterns: set[str] = field(
        default_factory=lambda: set(DEFAULT_EXCLUDED_PATTERNS)
    )


@dataclass
class Candidate:
    path: Path
    score: int
    reason: str


@dataclass
class PackageResult:
    requested: list[str] = field(default_factory=list)
    included: list[Path] = field(default_factory=list)
    auto_discovered: list[tuple[Path, str]] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    excluded: list[tuple[Path, str]] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Request parsing
# ---------------------------------------------------------------------------

class RequestParser:
    PATH_RE = re.compile(
        r"`([^`]+)`|"
        r"(?<![\w./-])((?:app|src|frontend|backend|tests?|test)[\w./-]+)"
    )

    SECTION_RE = re.compile(
        r"(?im)^\s*#{0,6}\s*(Backend|Frontend|Tests?)\s*:?\s*$"
    )

    def parse_paths(self, request: str) -> list[str]:
        found: list[str] = []

        for match in self.PATH_RE.finditer(request):
            value = (match.group(1) or match.group(2) or "").strip()
            value = value.rstrip(".,;:)")

            if self.looks_like_path(value):
                found.append(value)

        return self._unique(found)

    def parse_requirements(self, request: str) -> list[str]:
        """
        Extract non-path list items. These become semantic search queries.

        Examples:
          Entity Investigation page
          frontend API client
          alert-search tests
          intelligence/threat-intel tests
        """
        requirements: list[str] = []

        for raw in request.splitlines():
            line = raw.strip()

            if not line:
                continue

            line = re.sub(r"^[-*+]\s+", "", line)
            line = re.sub(r"^\d+[.)]\s+", "", line)
            line = line.strip("` ")

            if not line or self.looks_like_path(line):
                continue

            # Ignore section headings.
            if self.SECTION_RE.match(line):
                continue

            # Only search reasonably specific request items.
            if len(line) >= 4:
                requirements.append(line)

        return self._unique(requirements)

    @staticmethod
    def looks_like_path(value: str) -> bool:
        if "/" in value or "\\" in value:
            return True

        suffixes = (
            ".py", ".js", ".jsx", ".ts", ".tsx", ".vue",
            ".svelte", ".html", ".css", ".scss", ".json",
            ".yaml", ".yml", ".md", ".sh",
        )
        return value.lower().endswith(suffixes)

    @staticmethod
    def _unique(values: Iterable[str]) -> list[str]:
        result = []
        seen = set()

        for value in values:
            key = value.lower()
            if key not in seen:
                seen.add(key)
                result.append(value)

        return result


# ---------------------------------------------------------------------------
# Safe project scanning
# ---------------------------------------------------------------------------

class ProjectScanner:
    def __init__(self, config: Config):
        self.config = config

    def iter_files(self) -> Iterable[Path]:
        """
        os.walk is used instead of Path.rglob so excluded directories are
        pruned before traversal.
        """
        root = self.config.root

        for current, dirs, files in os.walk(root):
            dirs[:] = [
                d for d in dirs
                if d not in self.config.excluded_dirs
            ]

            current_path = Path(current)

            for filename in files:
                path = current_path / filename

                if self.should_exclude(path):
                    continue

                yield path

    def resolve_path(self, requested: str) -> list[Path]:
        root = self.config.root
        candidate = (root / requested).resolve()

        try:
            candidate.relative_to(root)
        except ValueError:
            return []

        if candidate.is_file():
            return [] if self.should_exclude(candidate) else [candidate]

        if candidate.is_dir():
            return list(self._walk(candidate))

        # Glob support, e.g. app/**/*.py
        try:
            matches = root.glob(requested)
        except (ValueError, OSError):
            return []

        results = []

        for match in matches:
            if match.is_file() and not self.should_exclude(match):
                results.append(match)
            elif match.is_dir():
                results.extend(self._walk(match))

        return results

    def _walk(self, directory: Path) -> Iterable[Path]:
        for current, dirs, files in os.walk(directory):
            dirs[:] = [
                d for d in dirs
                if d not in self.config.excluded_dirs
            ]

            for filename in files:
                path = Path(current) / filename
                if not self.should_exclude(path):
                    yield path

    def should_exclude(self, path: Path) -> bool:
        try:
            relative = path.relative_to(self.config.root)
        except ValueError:
            return True

        if any(part in self.config.excluded_dirs for part in relative.parts[:-1]):
            return True

        for pattern in self.config.excluded_patterns:
            if fnmatch.fnmatch(path.name, pattern):
                return True

        # Never package the output directory itself.
        try:
            path.relative_to(self.config.output_dir)
            return True
        except ValueError:
            pass

        return False

    def is_text_candidate(self, path: Path) -> bool:
        if path.suffix.lower() in TEXT_EXTENSIONS:
            return True

        # Useful extensionless source files.
        return path.name in {
            "Dockerfile", "Makefile", "Procfile",
            "requirements", "requirements-dev",
        }

    def read_text(self, path: Path) -> str:
        try:
            if path.stat().st_size > MAX_TEXT_FILE_BYTES:
                return ""

            return path.read_text(
                encoding="utf-8",
                errors="ignore",
            )
        except (OSError, UnicodeError):
            return ""


# ---------------------------------------------------------------------------
# Semantic discovery
# ---------------------------------------------------------------------------

class SemanticFinder:
    """
    Finds files for vague requirements where the user did not give a path.

    The scoring intentionally prefers filenames and source directories over
    arbitrary content matches.
    """

    STOP_WORDS = {
        "the", "and", "for", "with", "page", "component", "file",
        "current", "existing", "relevant", "tests", "test", "backend",
        "frontend", "please", "also", "include", "client", "all",
        "these", "that", "from", "into", "investigation",
    }

    ALIASES = {
        "entity investigation": [
            "entity", "investigation", "investigate",
        ],
        "alert investigation": [
            "alert", "investigation", "investigate",
        ],
        "timeline": [
            "timeline", "investigation_timeline",
        ],
        "frontend api client": [
            "api", "client", "http", "axios", "fetch",
        ],
        "routing navigation": [
            "router", "routing", "routes", "navigation", "nav",
        ],
        "intelligence threat-intel tests": [
            "threat", "intel", "intelligence",
        ],
        "prevalence tests": [
            "prevalence",
        ],
        "timeline tests": [
            "timeline",
        ],
        "alert-search tests": [
            "alert", "search",
        ],
        "entity-investigation tests": [
            "entity", "investigation",
        ],
    }

    def __init__(self, scanner: ProjectScanner, config: Config):
        self.scanner = scanner
        self.config = config
        self.files = list(scanner.iter_files())

    def find(
        self,
        requirement: str,
        *,
        tests_only: bool = False,
        limit: int = 8,
    ) -> list[Candidate]:

        normalized = re.sub(r"[^a-z0-9]+", " ", requirement.lower())
        tokens = [
            token for token in normalized.split()
            if token not in self.STOP_WORDS and len(token) > 2
        ]

        # Alias expansion for common project concepts.
        alias_tokens = []
        for alias, values in self.ALIASES.items():
            if alias in requirement.lower():
                alias_tokens.extend(values)

        tokens = list(dict.fromkeys(tokens + alias_tokens))

        candidates: list[Candidate] = []

        for path in self.files:
            relative = path.relative_to(self.config.root)
            rel_text = str(relative).lower().replace("\\", " ")
            name_text = path.stem.lower().replace("_", " ").replace("-", " ")

            if tests_only and not self._is_test(path):
                continue

            score = 0
            reasons = []

            # Token matches in filename are strongest.
            for token in tokens:
                if token in name_text:
                    score += 12
                    reasons.append(f"name:{token}")
                elif token in rel_text:
                    score += 5
                    reasons.append(f"path:{token}")

            # Source content is weaker, but catches vague concepts.
            if score < 30 and scanner_is_searchable(path):
                content = self.scanner.read_text(path).lower()

                for token in tokens[:12]:
                    if token in content:
                        score += 2
                        reasons.append(f"content:{token}")

            # Frontend/backend hints.
            if "frontend" in requirement.lower():
                if any(part in {"frontend", "web", "ui", "client"} for part in relative.parts):
                    score += 10
                    reasons.append("frontend-area")

            if "backend" in requirement.lower():
                if any(part in {"app", "src", "backend", "server"} for part in relative.parts):
                    score += 6
                    reasons.append("backend-area")

            if score:
                candidates.append(
                    Candidate(
                        path=path,
                        score=score,
                        reason=", ".join(reasons[:6]),
                    )
                )

        candidates.sort(
            key=lambda item: (-item.score, len(str(item.path)))
        )

        return candidates[:limit]

    @staticmethod
    def _is_test(path: Path) -> bool:
        lower = str(path).lower()
        return (
            path.name.startswith("test_")
            or path.name.endswith("_test.py")
            or "/tests/" in lower
            or "\\tests\\" in lower
            or "/test/" in lower
            or "\\test\\" in lower
        )


def scanner_is_searchable(path: Path) -> bool:
    return (
        path.suffix.lower() in TEXT_EXTENSIONS
        or path.name in {"Dockerfile", "Makefile", "Procfile"}
    )


# ---------------------------------------------------------------------------
# Python dependency discovery
# ---------------------------------------------------------------------------

class PythonDependencyFinder:
    IMPORT_RE = re.compile(
        r"(?m)^\s*(?:from\s+([A-Za-z_][\w.]*)\s+import|import\s+([A-Za-z_][\w.]*))"
    )

    def __init__(self, scanner: ProjectScanner):
        self.scanner = scanner

    def find_related(self, source: Path) -> list[Path]:
        if source.suffix != ".py":
            return []

        content = self.scanner.read_text(source)
        if not content:
            return []

        imports = []
        for match in self.IMPORT_RE.finditer(content):
            imports.append(match.group(1) or match.group(2))

        results = []

        for module in imports:
            if module.startswith(("app.", "src.")):
                target = self._module_to_path(module)

                if target:
                    results.append(target)

        return results

    def _module_to_path(self, module: str) -> Path | None:
        parts = module.split(".")

        base = self.scanner.config.root

        # Try app/module.py, app/module/__init__.py, src/module.py, etc.
        for top in ("app", "src"):
            if parts[0] != top:
                continue

            path = base.joinpath(*parts).with_suffix(".py")

            if path.is_file() and not self.scanner.should_exclude(path):
                return path

            package = base.joinpath(*parts, "__init__.py")

            if package.is_file() and not self.scanner.should_exclude(package):
                return package

        return None


# ---------------------------------------------------------------------------
# Secret scanner
# ---------------------------------------------------------------------------

class SecretScanner:
    def contains_secret(self, path: Path) -> bool:
        try:
            if path.stat().st_size > MAX_SCAN_FILE_BYTES:
                return False

            data = path.read_bytes()
        except OSError:
            return False

        if b"\x00" in data[:8192]:
            return False

        text = data.decode("utf-8", errors="ignore")

        return any(pattern.search(text) for pattern in SECRET_PATTERNS)


# ---------------------------------------------------------------------------
# Package builder
# ---------------------------------------------------------------------------

class PackageBuilder:
    def __init__(self, config: Config):
        self.config = config

    def build(
        self,
        result: PackageResult,
        request: str,
    ) -> Path:

        self.config.output_dir.mkdir(
            parents=True,
            exist_ok=True,
        )

        timestamp = datetime.now().strftime("%Y-%m-%d_%H%M%S")
        zip_path = (
            self.config.output_dir
            / f"{self.config.root.name}-chatgpt-{timestamp}.zip"
        )

        manifest = self._manifest(result, request)
        tree = self._tree(result.included)

        with zipfile.ZipFile(
            zip_path,
            "w",
            compression=zipfile.ZIP_DEFLATED,
            compresslevel=9,
        ) as archive:

            for path in sorted(set(result.included)):
                relative = path.relative_to(self.config.root)

                archive.write(
                    path,
                    arcname=str(relative),
                )

            archive.writestr("MANIFEST.txt", manifest)
            archive.writestr("PROJECT_TREE.txt", tree)

        return zip_path

    def _manifest(
        self,
        result: PackageResult,
        request: str,
    ) -> str:

        lines = [
            "CHATGPT PROJECT PACKAGE",
            "=" * 72,
            f"Created: {datetime.now().astimezone().isoformat()}",
            f"Project: {self.config.root.name}",
            f"Files:   {len(result.included)}",
            "",
            "ORIGINAL REQUEST",
            "-" * 72,
            request.strip(),
            "",
            "EXPLICITLY REQUESTED / RESOLVED",
            "-" * 72,
        ]

        for path in sorted(result.included):
            lines.append(
                str(path.relative_to(self.config.root))
            )

        if result.auto_discovered:
            lines.extend([
                "",
                "AUTO-DISCOVERED FILES",
                "-" * 72,
            ])

            for path, reason in sorted(result.auto_discovered):
                lines.append(
                    f"{path.relative_to(self.config.root)}  [{reason}]"
                )

        if result.missing:
            lines.extend([
                "",
                "UNRESOLVED REQUEST ITEMS",
                "-" * 72,
            ])
            lines.extend(result.missing)

        if result.excluded:
            lines.extend([
                "",
                "EXCLUDED BY SAFETY/FILTERS",
                "-" * 72,
            ])

            for path, reason in result.excluded:
                lines.append(
                    f"{path.relative_to(self.config.root)}  [{reason}]"
                )

        lines.extend([
            "",
            "DEFAULT EXCLUSIONS",
            "-" * 72,
            ", ".join(sorted(self.config.excluded_dirs)),
            "",
            "This package was generated automatically. Review the manifest",
            "before uploading if the repository contains sensitive material.",
        ])

        return "\n".join(lines) + "\n"

    @staticmethod
    def _tree(files: list[Path]) -> str:
        roots = {}

        for path in sorted(files):
            parts = path.parts
            node = roots

            for part in parts:
                node = node.setdefault(part, {})

        lines = []

        def render(node: dict, prefix: str = ""):
            items = list(node.items())

            for index, (name, children) in enumerate(items):
                connector = "└── " if index == len(items) - 1 else "├── "
                lines.append(prefix + connector + name)

                if children:
                    extension = "    " if index == len(items) - 1 else "│   "
                    render(children, prefix + extension)

        render(roots)

        return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Cleanup
# ---------------------------------------------------------------------------

class CleanupScheduler:
    def __init__(self, seconds: int):
        self.seconds = seconds

    def schedule(self, path: Path) -> None:
        """
        Daemon thread: cleanup does not block the terminal.

        The thread only deletes the exact ZIP it was given, never the whole
        output directory.
        """
        thread = threading.Thread(
            target=self._cleanup,
            args=(path,),
            daemon=True,
        )
        thread.start()

    def _cleanup(self, path: Path) -> None:
        time.sleep(self.seconds)

        try:
            if path.is_file():
                path.unlink()
                print(
                    f"\n[cleanup] Deleted expired package: {path}",
                    flush=True,
                )
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Main application
# ---------------------------------------------------------------------------

class ChatGPTPackager:
    def __init__(self, config: Config):
        self.config = config
        self.parser = RequestParser()
        self.scanner = ProjectScanner(config)
        self.semantic = SemanticFinder(self.scanner, config)
        self.dependencies = PythonDependencyFinder(self.scanner)
        self.secrets = SecretScanner()
        self.builder = PackageBuilder(config)
        self.cleanup = CleanupScheduler(config.cleanup_seconds)

    def run(self, request: str) -> Path:
        explicit_paths = self.parser.parse_paths(request)
        requirements = self.parser.parse_requirements(request)

        result = PackageResult(requested=explicit_paths)

        self._resolve_explicit(explicit_paths, result)
        self._resolve_vague_requirements(requirements, result)
        self._discover_dependencies(result)
        self._apply_safety_filter(result)

        if not result.included:
            raise RuntimeError(
                "No files were found. Check the project root and request."
            )

        # Limit accidental over-discovery.
        if len(result.included) > self.config.max_discovery_files:
            result.included = result.included[:self.config.max_discovery_files]

        zip_path = self.builder.build(result, request)
        self.cleanup.schedule(zip_path)

        self._print_summary(result, zip_path)

        return zip_path

    def _resolve_explicit(
        self,
        paths: list[str],
        result: PackageResult,
    ) -> None:

        for requested in paths:
            matches = self.scanner.resolve_path(requested)

            if matches:
                result.included.extend(matches)
            else:
                result.missing.append(requested)

    def _resolve_vague_requirements(
        self,
        requirements: list[str],
        result: PackageResult,
    ) -> None:

        explicit_text = "\n".join(result.requested).lower()

        for requirement in requirements:

            # Do not semantic-search prose that is simply the surrounding
            # explanation of explicit paths.
            normalized = requirement.lower()

            if len(requirement.split()) < 2:
                continue

            tests_only = any(
                token in normalized
                for token in (" test", "tests", "testing")
            )

            candidates = self.semantic.find(
                requirement,
                tests_only=tests_only,
                limit=6,
            )

            # Only accept meaningful matches.
            accepted = [
                candidate for candidate in candidates
                if candidate.score >= 10
            ]

            if not accepted:
                # Try once as a normal source/UI search if the test heuristic
                # was too strict.
                if tests_only:
                    accepted = [
                        candidate
                        for candidate in self.semantic.find(
                            requirement,
                            tests_only=False,
                            limit=6,
                        )
                        if candidate.score >= 12
                    ]

            for candidate in accepted:
                result.included.append(candidate.path)
                result.auto_discovered.append(
                    (candidate.path, f"{requirement}: {candidate.reason}")
                )

    def _discover_dependencies(
        self,
        result: PackageResult,
    ) -> None:

        current = list(dict.fromkeys(result.included))

        for _ in range(self.config.dependency_depth):
            discovered = []

            for path in current:
                dependency = self.dependencies.find_related(path)

                for dep in dependency:
                    if dep not in result.included:
                        discovered.append(dep)

            for dep in discovered:
                result.included.append(dep)
                result.auto_discovered.append(
                    (dep, "Python import dependency")
                )

            current = discovered

    def _apply_safety_filter(
        self,
        result: PackageResult,
    ) -> None:

        clean = []
        seen = set()

        for path in result.included:
            path = path.resolve()

            if path in seen:
                continue

            seen.add(path)

            if self.scanner.should_exclude(path):
                result.excluded.append(
                    (path, "default exclusion")
                )
                continue

            if self.secrets.contains_secret(path):
                result.excluded.append(
                    (path, "possible secret/credential")
                )
                continue

            clean.append(path)

        result.included = clean

    @staticmethod
    def _print_summary(
        result: PackageResult,
        zip_path: Path,
    ) -> None:

        print()
        print("=" * 72)
        print("  PACKAGE READY")
        print("=" * 72)
        print()
        print(f"  ZIP   : {zip_path}")
        print(f"  FILES : {len(result.included)}")

        if result.auto_discovered:
            print(
                f"  AUTO  : {len(set(p for p, _ in result.auto_discovered))}"
            )

        if result.missing:
            print()
            print("  Unresolved request items:")
            for item in result.missing:
                print(f"    ! {item}")

        print()
        print("  The ZIP will be deleted automatically after 10 minutes.")
        print("  Only this generated ZIP is deleted; your project is untouched.")
        print()
        print("  Upload the ZIP to ChatGPT.")
        print()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def print_banner(config: Config) -> None:
    print()
    print("╔" + "═" * 70 + "╗")
    print("║" + " ChatGPT Project Packager".center(70) + "║")
    print("╚" + "═" * 70 + "╝")
    print()
    print(f"Project : {config.root}")
    print(f"Output  : {config.output_dir}")
    print(f"Cleanup : {config.cleanup_seconds // 60} minutes")
    print()
    print("Paste your request below.")
    print("Press Ctrl+D when finished (Linux/macOS).")
    print("On Windows use Ctrl+Z followed by Enter.")
    print()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Create a clean ChatGPT-ready project ZIP."
    )

    parser.add_argument(
        "--root",
        default=".",
        help="Project root. Defaults to current directory.",
    )

    parser.add_argument(
        "--output",
        default="./chatgpt-packages",
        help="Temporary package directory.",
    )

    parser.add_argument(
        "--cleanup",
        type=int,
        default=600,
        help="Delete generated ZIP after N seconds. Default: 600.",
    )

    args = parser.parse_args()

    root = Path(args.root).expanduser().resolve()

    if not root.is_dir():
        print(f"ERROR: Project root does not exist: {root}", file=sys.stderr)
        return 1

    output = Path(args.output).expanduser().resolve()

    config = Config(
        root=root,
        output_dir=output,
        cleanup_seconds=max(1, args.cleanup),
    )

    print_banner(config)

    try:
        request = sys.stdin.read()
    except KeyboardInterrupt:
        print("\nCancelled.")
        return 130

    if not request.strip():
        print("ERROR: No request was supplied.", file=sys.stderr)
        return 1

    print("Analyzing request...")
    print()

    try:
        ChatGPTPackager(config).run(request)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
