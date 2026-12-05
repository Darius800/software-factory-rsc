"""Repository trees of Next.js App Router projects (CEAC Virtual) use [param], [[...param]],
(group) and @slot segments. path_is_safe refused them, so a base tree containing
apps/web/src/app/mundo-aula/[floor]/[classroom]/page.tsx could not be loaded at all."""
import unittest

from factory_governance.policy import path_is_safe, path_matches


class RoutePathTests(unittest.TestCase):
    def test_next_app_router_segments_are_safe(self):
        for path in ("apps/web/src/app/mundo-aula/[floor]/[classroom]/page.tsx",
                     "apps/web/src/app/campus/directorio/[floor]/[[...detail]]/page.tsx",
                     "apps/web/src/app/(auth)/login/page.tsx",
                     "apps/web/src/app/@modal/default.tsx"):
            with self.subTest(path=path):
                self.assertTrue(path_is_safe(path))

    def test_the_existing_refusals_are_kept(self):
        for path in ("art/elevator/Panel ascensor.aseprite", "a/../b", "/abs", "a\b", "AGENTS.md.", "nul.txt",
                     "a/b:c", "a/~1/b", "", "a//b"):
            with self.subTest(path=path):
                self.assertFalse(path_is_safe(path))

    def test_brackets_are_literal_in_factory_globs(self):
        self.assertTrue(path_matches("apps/[floor]/page.tsx", "apps/[floor]/page.tsx"))
        self.assertFalse(path_matches("apps/[floor]/page.tsx", "apps/f/page.tsx"))
        self.assertTrue(path_matches("apps/**", "apps/[floor]/[[...detail]]/page.tsx"))


if __name__ == "__main__":
    unittest.main()
