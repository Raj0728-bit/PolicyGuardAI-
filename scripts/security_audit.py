"""Static Application Security Testing (SAST) & Zero-Trust Repo Audit."""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

SECRET_PATTERNS = [
    (r"AKIA[0-9A-Z]{16}", "Hardcoded AWS Access Key"),
    (r"AIza[0-9A-Za-z\-_]{35}", "Hardcoded Google/Gemini API Key"),
    (r"sk-[A-Za-z0-9]{24,}", "Hardcoded Secret API Key"),
    (r"ghp_[A-Za-z0-9]{36}", "Hardcoded GitHub Token"),
]

DANGEROUS_CODE_PATTERNS = [
    (r"\beval\s*\(", "Dangerous eval() call"),
    (r"\bexec\s*\(", "Dangerous exec() call"),
    (r"shell\s*=\s*True", "Dangerous subprocess shell=True"),
    (r"pickle\.loads\s*\(", "Unsafe pickle.loads()"),
    (r"text\s*\(\s*f[\"']", "Potential raw f-string SQL interpolation"),
]


def run_sast_audit() -> list[str]:
    findings: list[str] = []

    # 1. Check .gitignore covers sensitive files
    gi_path = ROOT / ".gitignore"
    gi_text = gi_path.read_text(encoding="utf-8") if gi_path.is_file() else ""
    for req in (".env", "*.db", "chroma_store/"):
        if req not in gi_text:
            findings.append(f".gitignore missing required exclusion: {req}")

    # 2. Scan source files (excluding venv, .git, tests, and this script)
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        parts = set(path.parts)
        if parts & {"venv", ".venv", ".git", "__pycache__", ".pytest_cache", "chroma_store"}:
            continue
        if path.name in {".env", "policyguard.db"}:
            continue
        if path.suffix not in {".py", ".js", ".html", ".css", ".yml", ".yaml", ".json"}:
            continue

        rel = path.relative_to(ROOT).as_posix()
        content = path.read_text(encoding="utf-8", errors="ignore")

        if rel != "backend/tests/test_policyguard.py" and rel != "scripts/security_audit.py":
            for pat, label in SECRET_PATTERNS:
                if re.search(pat, content):
                    findings.append(f"{rel}: {label}")

        if path.suffix == ".py" and rel not in {"scripts/security_audit.py", "backend/tests/test_policyguard.py"}:
            for pat, label in DANGEROUS_CODE_PATTERNS:
                if re.search(pat, content):
                    findings.append(f"{rel}: {label}")

    # 3. Verify CI workflow least-privilege permissions
    ci_path = ROOT / ".github" / "workflows" / "ci.yml"
    if ci_path.is_file():
        ci_text = ci_path.read_text(encoding="utf-8")
        if "permissions:" not in ci_text or "contents: read" not in ci_text:
            findings.append("CI workflow missing strict least-privilege 'permissions: contents: read'")

    return findings


if __name__ == "__main__":
    issues = run_sast_audit()
    if issues:
        print("SAST AUDIT FAILED:")
        for issue in issues:
            print(f" - {issue}")
        sys.exit(1)
    print("SAST AUDIT PASSED: 0 critical findings.")
