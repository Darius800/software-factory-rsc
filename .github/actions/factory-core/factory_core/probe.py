"""Trivial module proving that Python code shipped by the Core runs in a client job."""

import sys

from factory_core import COMPONENT, VERSION


def main() -> int:
    print(f"FACTORY_CORE_MODULE_OK component={COMPONENT} version={VERSION}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
