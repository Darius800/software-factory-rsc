"""Reviewed native package inventory contract.

Draft validation supports legacy single-version fixtures. Active execution
requires the explicit pnpm graph and a restricted source-only layout, or
the reviewed ordinary Composer library inventory.
"""
import copy
from dataclasses import dataclass

from factory_exec.native_packages import (
    ArchivePin, ComposerSource, validate_pins, validate_composer_sources, validate_pnpm_graph,
)
from factory_exec import ExecError
from factory_governance.canonical import digest
from factory_pipeline import PipelineError


@dataclass(frozen=True)
class ReviewedPackages:
    manager: str
    pins: tuple[ArchivePin, ...]
    sources: tuple[ComposerSource, ...]
    graph: dict | None = None


def reviewed_packages(spec, contract, language):
    if (not isinstance(contract, dict)
            or not {"manager", "packages", "sources"} <= set(contract)
            or set(contract) - {"manager", "packages", "sources", "graph"}
            or not isinstance(contract["packages"], list)
            or not isinstance(contract["sources"], list)):
        raise PipelineError("invalid reviewed native package contract")
    manager = contract["manager"]
    if not ((manager == "pnpm" and language in ("javascript", "typescript"))
            or (manager == "composer" and language == "php")):
        raise PipelineError("native package manager does not match language")
    if (any(not isinstance(row, dict) or set(row) != {"name", "version", "sha512"}
            for row in contract["packages"])
            or any(not isinstance(row, dict) or set(row) != {"name", "repository", "commit"}
                   for row in contract["sources"])):
        raise PipelineError("invalid reviewed package or source rows")
    pins = tuple(ArchivePin(**row) for row in contract["packages"])
    sources = tuple(ComposerSource(**row) for row in contract["sources"])
    try:
        graph = contract.get("graph")
        if "graph" in contract:
            if manager != "pnpm" or graph is None:
                raise ExecError("invalid pnpm graph binding")
            validate_pnpm_graph(pins, graph)
        else:
            validate_pins(pins, manager)
        if manager == "composer":
            validate_composer_sources(pins, sources)
        elif sources:
            raise ExecError("pnpm uses only the fixed npm registry")
    except ExecError as exc:
        raise PipelineError("invalid reviewed package inventory") from exc
    if spec.get("dependencies") != ["native-packages:" + digest(contract)]:
        raise PipelineError("specification does not authorize exact native package inventory")
    return ReviewedPackages(manager, pins, sources, copy.deepcopy(graph))


def validate_active_packages(contract, language):
    """Reject legacy fixture mode, cross-language and framework collisions."""
    if not isinstance(contract, ReviewedPackages):
        raise PipelineError("invalid native package executor contract")
    try:
        if contract.manager == "pnpm" and language in ("javascript", "typescript"):
            if contract.sources or contract.graph is None:
                raise ExecError("active pnpm requires an explicit reviewed graph")
            validate_pnpm_graph(contract.pins, contract.graph)
            if any(pin.name in {"jest", "vitest", "@jest/globals"} for pin in contract.pins):
                raise ExecError("application dependency collides with Core framework")
        elif contract.manager == "composer" and language == "php":
            if contract.graph is not None:
                raise ExecError("unexpected Composer graph")
            validate_composer_sources(contract.pins, contract.sources)
        else:
            raise ExecError("native package manager differs from executor language")
    except ExecError as exc:
        raise PipelineError("unsupported active native package contract") from exc
    return contract


def active_packages(spec, binding, language):
    if "native_packages" not in binding:
        return None
    return validate_active_packages(reviewed_packages(spec, binding["native_packages"], language), language)
