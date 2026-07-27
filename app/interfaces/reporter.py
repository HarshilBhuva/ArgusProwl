"""Reporter interface.

Defines the contract for components that generate reports
(PDF, HTML, CSV, etc.) from detection and alert data.
"""

from abc import ABC, abstractmethod
from pathlib import Path


class Reporter(ABC):
    """Abstract report generator.

    Implementations produce human-readable output in a specific format.
    """

    @abstractmethod
    def generate(self, data: dict[str, object], output_path: Path) -> Path:
        """Generate a report and write it to *output_path*.

        Args:
            data: Report data — structure depends on the reporter type.
            output_path: Filesystem path for the output file.

        Returns:
            The resolved path of the generated report.

        Raises:
            StorageError: If writing the report fails.
        """

    @property
    @abstractmethod
    def format_name(self) -> str:
        """Human-readable name of the output format (e.g. ``"PDF"``)."""
