from __future__ import annotations

import pytest

from wta.analyzers import Options
from wta.case import Case
from wta.demo import build_case, build_ez_dir
from wta.engine import analyze
from wta.rules import RuleSet


@pytest.fixture(scope="session")
def rules() -> RuleSet:
    return RuleSet.load()


@pytest.fixture(scope="session")
def demo(tmp_path_factory):
    base = tmp_path_factory.mktemp("demo")
    return {"bad": build_case(base), "good": build_case(base, malicious=False), "ez": build_ez_dir(base), "base": base}


@pytest.fixture(scope="session")
def bad_result(demo, rules):
    with Case.open(demo["bad"]) as case:
        return analyze(case, rules, Options(ez_dir=demo["ez"]))


@pytest.fixture(scope="session")
def good_result(demo, rules):
    with Case.open(demo["good"]) as case:
        return analyze(case, rules, Options())
