"""Java adapter: Maven and Gradle, JUnit reports, compilation, build, dependencies.

The Gradle wrapper (gradlew, gradle-wrapper.jar) belongs to the candidate and is
never used: the system Gradle runs instead. Dependencies are fetched in the
prepare phase (network); tests run offline.
"""

from pathlib import Path

from factory_adapters.base import Command, Project, safe_rel


def detect(rel: str, files: set[str], path: Path) -> Project | None:
    if "pom.xml" in files:
        return Project("java", rel, "maven", "junit", "pom.xml", ("build",))
    for name in ("build.gradle.kts", "build.gradle"):
        if name in files:
            lock = "gradle.lockfile" if "gradle.lockfile" in files else None
            return Project("java", rel, "gradle", "junit", lock, ("build",))
    return None


def report_globs(p: Project) -> list[str]:
    return ["target/surefire-reports/TEST-*.xml"] if p.tool == "maven" else ["build/test-results/test/*.xml"]


def commands(p: Project, tests: list[str] | None, report: str) -> list[Command]:
    tests = [safe_rel(t) for t in (tests or [])]
    selectors = [Path(t).stem for t in tests]
    if p.tool == "maven":
        sel = (f"-Dtest={','.join(selectors)}",) if selectors else ()
        return [
            # Offline tests need dynamically selected providers declared as plugin dependencies.
            Command("prepare", ("mvn", "-B", "-q", "dependency:go-offline"), p.root, 1200, network=True),
            Command("test", ("mvn", "-B", "-o", "-Dsurefire.failIfNoSpecifiedTests=false", *sel, "test"),
                    p.root, 1800, report="target/surefire-reports", report_format="junit-dir"),
            Command("build", ("mvn", "-B", "-o", "-DskipTests", "package"), p.root, 900),
        ]
    sel = tuple(x for s in selectors for x in ("--tests", s))
    return [
        Command("prepare", ("gradle", "--no-daemon", "-q", "-I", "@core:gradle-resolve.init.gradle",
                            "factoryResolve"), p.root, 1200, network=True),
        Command("test", ("gradle", "--no-daemon", "--offline", "test", *sel), p.root, 1800,
                report="build/test-results/test", report_format="junit-dir"),
        Command("build", ("gradle", "--no-daemon", "--offline", "assemble"), p.root, 900),
    ]
