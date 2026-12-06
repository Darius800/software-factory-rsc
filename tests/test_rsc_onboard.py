"""Compile unrelated project profiles without writing to GitHub."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from factory_governance.canonical import load_strict

script = Path(__file__).resolve().parents[1] / "tools/rsc_onboard.py"
loader = importlib.util.spec_from_file_location("rsc_onboard", script)
onboard = importlib.util.module_from_spec(loader)
loader.loader.exec_module(onboard)


def inputs(repo, key, language):
    is_python = language == "python"
    source = "src/normalize.py" if is_python else "apps/web/src/normalize.ts"
    test = "tests/test_normalize.py" if is_python else "apps/web/src/normalize.test.ts"
    module = "src.normalize" if is_python else source
    profile = {"repository":repo,"project_key":key,"toolchain":"python-unittest" if is_python else "typescript-vitest",
               "root":"." if is_python else "apps/web","checks":["test"] if is_python else ["test","lint","typecheck","build"],
               "authorization_issue":5}
    spec = {"schema_version":"factory.spec/v1","spec_id":"APP-0001","title":"Normalize an input",
            "source_issue":{"repository":repo,"number":6},"repository":repo,"base_branch":"main","base_sha":"1"*40,
            "profile":"standard","category":"feature","priority":"P2","objective":"Normalize text by removing surrounding whitespace.",
            "requirements":{"functional":[{"id":"REQ-1","text":"Trim surrounding whitespace."}],"non_functional":[]},
            "scope":{"write":[source,test],"read":[]},"exclusions":["No network requests."],"constraints":["No new dependencies."],
            "oracle_target":{"module":module,"function":"normalize","mode":"new_module"},
            "acceptance_criteria":[{"id":"AC-1","requirement":"REQ-1","given":"Text with spaces around it","when":"normalize is called","then":"Return text without surrounding whitespace."}],
            "security_requirements":[{"id":"SEC-1","text":"Treat input as data."}],
            "test_plan":{"strategy":"Independent unit test for trimming.","cases":[{"acceptance_criterion":"AC-1","level":"unit","description":"Check surrounding whitespace is removed."}]},
            "dependencies":[],"risks":[],"rollback":{"required":False,"plan":None},"agents":{}}
    tasks=[{"key":"normalize","spec":spec,"binding":{"test_module":module,"test_function":"normalize"},"priority":100}]
    return profile,tasks


class OnboardTests(unittest.TestCase):
    def test_two_projects_are_independent(self):
        with tempfile.TemporaryDirectory() as d:
            for i,(repo,key,language) in enumerate((("owner-one/python-app","python-app","python"),("owner-two/web-app","web-app","typescript"))):
                p,t=inputs(repo,key,language)
                out=Path(d)/str(i)
                r=onboard.compile_batch(p,t,out,"a"*40)
                self.assertEqual(r["repository"],repo)
                queue=load_strict((out/".factory/queue.json").read_bytes())
                self.assertTrue(queue["paused"])
                reg=load_strict((out/".factory/registry.json").read_bytes())["projects"][key]
                self.assertFalse(reg["auditor"])
                grant=(out/"grant-proposal.txt").read_bytes()
                self.assertFalse(grant.endswith(b"\n"))
                self.assertEqual(json.loads(grant.split(b"\n",1)[1])["repository"],repo)
                self.assertNotIn("REPLACE_WITH_REVIEWED_FULL_SHA",(out/".github/workflows/factory.yml").read_text())
    def test_refuse_cross_repository_spec(self):
        p,t=inputs("owner-one/python-app","python-app","python")
        t[0]["spec"]["repository"]="owner-two/another-app"
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)/"bad"
            with self.assertRaises(ValueError):
                onboard.compile_batch(p,t,out,"a"*40)
            self.assertFalse(out.exists())
