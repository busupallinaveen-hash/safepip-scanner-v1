"""
safe-pip v1.0 test suite
Run with: pytest
"""

import json
import pytest
from click.testing import CliRunner

from safe_pip import __version__
from safe_pip.cli import main
from safe_pip.scanner import _check_typosquat, _score_local


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _mock_pypi(pkg="testpkg", version="1.0.0", author="Alice", releases=10,
               homepage="https://example.com", license_="MIT"):
    return {
        "name": pkg, "version": version, "summary": "A test package",
        "author": author, "license": license_, "requires_python": ">=3.8",
        "homepage": homepage, "keywords": "", "release_count": releases,
        "pypi_exists": True,
    }


def _no_typo():
    return {
        "known_threat": False, "likely_typosquat": False,
        "similar_legit_package": None, "highest_similarity": 0, "top_matches": [],
    }


# ---------------------------------------------------------------------------
# Version
# ---------------------------------------------------------------------------

class TestVersion:
    def test_version_is_string(self):
        assert isinstance(__version__, str)

    def test_version_format(self):
        parts = __version__.split(".")
        assert len(parts) == 3

    def test_version_is_1_0(self):
        assert __version__ == "1.0.0"

    def test_cli_version_flag(self):
        runner = CliRunner()
        result = runner.invoke(main, ["--version"])
        assert result.exit_code == 0
        assert "1.0.0" in result.output

    def test_cli_help_flag(self):
        runner = CliRunner()
        result = runner.invoke(main, ["--help"])
        assert result.exit_code == 0
        assert "scan" in result.output

    def test_no_watch_command_in_v10(self):
        """v1.0 does not have watch mode — that was added in v1.1."""
        runner = CliRunner()
        result = runner.invoke(main, ["--help"])
        assert "watch" not in result.output


# ---------------------------------------------------------------------------
# Typosquat detection
# ---------------------------------------------------------------------------

class TestTyposquat:
    def test_known_threat_colourama(self):
        r = _check_typosquat("colourama")
        assert r["known_threat"] is True
        assert r["likely_typosquat"] is True
        assert r["similar_legit_package"] == "colorama"

    def test_known_threat_requestss(self):
        r = _check_typosquat("requestss")
        assert r["likely_typosquat"] is True

    def test_known_threat_numppy(self):
        r = _check_typosquat("numppy")
        assert r["likely_typosquat"] is True

    def test_known_threat_diango(self):
        r = _check_typosquat("diango")
        assert r["known_threat"] is True
        assert r["similar_legit_package"] == "django"

    def test_clean_package_not_flagged(self):
        r = _check_typosquat("requests")
        assert r["likely_typosquat"] is False
        assert r["known_threat"] is False

    def test_numpy_not_flagged(self):
        r = _check_typosquat("numpy")
        assert r["likely_typosquat"] is False

    def test_flask_not_flagged(self):
        r = _check_typosquat("flask")
        assert r["likely_typosquat"] is False

    def test_result_has_required_keys(self):
        r = _check_typosquat("flask")
        for key in ("known_threat", "likely_typosquat", "similar_legit_package",
                    "highest_similarity", "top_matches"):
            assert key in r

    def test_top_matches_sorted_desc(self):
        r = _check_typosquat("numppy")
        if r["top_matches"]:
            sims = [m["similarity"] for m in r["top_matches"]]
            assert sims == sorted(sims, reverse=True)

    def test_top_matches_max_5(self):
        r = _check_typosquat("requestss")
        assert len(r["top_matches"]) <= 5

    def test_identical_to_trusted_not_flagged(self):
        for pkg in ["requests", "flask", "numpy", "pandas", "django"]:
            r = _check_typosquat(pkg)
            assert r["likely_typosquat"] is False, f"{pkg} should not be a typosquat"


# ---------------------------------------------------------------------------
# Local scorer
# ---------------------------------------------------------------------------

class TestLocalScorer:
    def test_trusted_package_install(self):
        for pkg in ["flask", "numpy", "pandas", "django", "requests"]:
            pypi = _mock_pypi(pkg)
            r = _score_local(pkg, pypi, _no_typo())
            assert r["decision"] == "INSTALL", f"{pkg} should be INSTALL"
            assert r["score"] == 0

    def test_known_dangerous_pycrypto(self):
        r = _score_local("pycrypto", _mock_pypi("pycrypto"), _no_typo())
        assert r["decision"] == "BLOCK"
        assert r["score"] >= 80

    def test_known_dangerous_colourama(self):
        r = _score_local("colourama", _mock_pypi("colourama"), _no_typo())
        assert r["decision"] == "BLOCK"

    def test_typosquat_blocked(self):
        typo = {"known_threat": False, "likely_typosquat": True,
                "similar_legit_package": "requests", "highest_similarity": 95, "top_matches": []}
        r = _score_local("requestss", _mock_pypi("requestss"), typo)
        assert r["decision"] == "BLOCK"
        assert r["score"] >= 90

    def test_not_on_pypi_blocked(self):
        r = _score_local("nonexistent-pkg-xyz", None, _no_typo())
        assert r["decision"] == "BLOCK"

    def test_no_homepage_penalised(self):
        pypi = _mock_pypi("unknownpkg", homepage="")
        r = _score_local("unknownpkg", pypi, _no_typo())
        assert r["score"] > 25

    def test_no_license_penalised(self):
        pypi = _mock_pypi("unknownpkg", license_="not specified")
        r = _score_local("unknownpkg", pypi, _no_typo())
        assert r["score"] > 25

    def test_few_releases_penalised(self):
        pypi = _mock_pypi("newpkg", releases=1)
        r = _score_local("newpkg", pypi, _no_typo())
        assert r["score"] > 25

    def test_output_schema(self):
        r = _score_local("flask", _mock_pypi("flask"), _no_typo())
        for key in ("score", "verdict", "decision", "decision_reason",
                    "findings", "analysis", "recommendation",
                    "trust_score", "known_cves", "metrics"):
            assert key in r, f"Missing key: {key}"

    def test_score_clamped_0_to_100(self):
        r = _score_local("flask", _mock_pypi("flask"), _no_typo())
        assert 0 <= r["score"] <= 100

    def test_verdict_matches_score(self):
        pypi = _mock_pypi("flask")
        r = _score_local("flask", pypi, _no_typo())
        if r["score"] >= 66:
            assert r["verdict"] == "HIGH"
        elif r["score"] >= 31:
            assert r["verdict"] == "MEDIUM"
        else:
            assert r["verdict"] == "LOW"


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------

class TestInputValidation:
    def test_empty_string_raises(self):
        from safe_pip.scanner import scan
        with pytest.raises(ValueError):
            scan("")

    def test_whitespace_raises(self):
        from safe_pip.scanner import scan
        with pytest.raises(ValueError):
            scan("   ")

    def test_invalid_chars_raises(self):
        from safe_pip.scanner import scan
        with pytest.raises(ValueError):
            scan("!!!")

    def test_valid_name_with_hyphens(self):
        from safe_pip.scanner import scan
        # Should not raise ValueError — may fail on network but not on validation
        try:
            scan("my-package")
        except ValueError:
            pytest.fail("Valid name with hyphens should not raise ValueError")
        except Exception:
            pass  # Network errors are fine

    def test_valid_name_with_dots(self):
        from safe_pip.scanner import scan
        try:
            scan("my.package")
        except ValueError:
            pytest.fail("Valid name with dots should not raise ValueError")
        except Exception:
            pass


# ---------------------------------------------------------------------------
# CLI scan command
# ---------------------------------------------------------------------------

class TestScanCommand:
    def test_scan_trusted_exits_0(self):
        runner = CliRunner()
        result = runner.invoke(main, ["scan", "flask"])
        assert result.exit_code == 0

    def test_scan_trusted_shows_install(self):
        runner = CliRunner()
        result = runner.invoke(main, ["scan", "numpy"])
        assert "INSTALL" in result.output

    def test_scan_typosquat_shows_block(self):
        runner = CliRunner()
        result = runner.invoke(main, ["scan", "requestss"])
        assert "BLOCK" in result.output

    def test_scan_json_valid(self):
        runner = CliRunner()
        result = runner.invoke(main, ["scan", "flask", "--json"])
        assert result.exit_code == 0
        parsed = json.loads(result.output)
        assert parsed["package"] == "flask"
        assert "score" in parsed
        assert "decision" in parsed
        assert "findings" in parsed

    def test_scan_json_findings_list(self):
        runner = CliRunner()
        result = runner.invoke(main, ["scan", "flask", "--json"])
        parsed = json.loads(result.output)
        assert isinstance(parsed["findings"], list)

    def test_fail_on_high_safe_exits_0(self):
        runner = CliRunner()
        result = runner.invoke(main, ["scan", "flask", "--fail-on", "high"])
        assert result.exit_code == 0

    def test_fail_on_warn_safe_exits_0(self):
        runner = CliRunner()
        result = runner.invoke(main, ["scan", "numpy", "--fail-on", "warn"])
        assert result.exit_code == 0

    def test_fail_on_warn_dangerous_exits_1(self):
        runner = CliRunner()
        result = runner.invoke(main, ["scan", "pycrypto", "--fail-on", "warn"])
        assert result.exit_code == 1

    def test_fail_on_high_dangerous_exits_1(self):
        runner = CliRunner()
        result = runner.invoke(main, ["scan", "colourama", "--fail-on", "high"])
        assert result.exit_code == 1

    def test_scan_empty_fails_gracefully(self):
        runner = CliRunner()
        result = runner.invoke(main, ["scan", ""])
        assert result.exit_code != 0

    def test_scan_invalid_chars_fails_gracefully(self):
        runner = CliRunner()
        result = runner.invoke(main, ["scan", "!!!"])
        assert result.exit_code != 0

    def test_scan_multiple_trusted(self):
        runner = CliRunner()
        for pkg in ["flask", "numpy", "pandas"]:
            result = runner.invoke(main, ["scan", pkg])
            assert result.exit_code == 0, f"{pkg} scan failed"

    def test_scan_known_dangerous(self):
        runner = CliRunner()
        for pkg in ["pycrypto", "colourama"]:
            result = runner.invoke(main, ["scan", pkg, "--json"])
            parsed = json.loads(result.output)
            assert parsed["decision"] == "BLOCK", f"{pkg} should be BLOCK"

    def test_scan_typosquats(self):
        runner = CliRunner()
        for pkg in ["requestss", "numppy", "diango"]:
            result = runner.invoke(main, ["scan", pkg, "--json"])
            parsed = json.loads(result.output)
            assert parsed["decision"] == "BLOCK", f"{pkg} should be BLOCK"


# ---------------------------------------------------------------------------
# Known limitations (v1.0)
# ---------------------------------------------------------------------------

class TestKnownLimitations:
    def test_no_watch_command(self):
        """v1.0 has no watch mode — added in v1.1."""
        runner = CliRunner()
        result = runner.invoke(main, ["watch", "enable"])
        assert result.exit_code != 0
        assert "No such command" in result.output

    def test_no_cache_no_from_cache_field(self):
        """v1.0 has no scan cache."""
        from safe_pip.scanner import scan
        r = scan("flask")
        assert "from_cache" not in r

    def test_no_python_m_module(self):
        """v1.0 has no __main__.py — python -m safe_pip not supported."""
        import importlib.util
        import os
        main_path = os.path.join(os.path.dirname(__file__), "..", "safe_pip", "__main__.py")
        assert not os.path.exists(main_path)
