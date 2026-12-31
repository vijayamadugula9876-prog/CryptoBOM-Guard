import argparse
import json
import re
from pathlib import Path


def detect_findings(source, service, input_path):
    findings = []

    pattern = re.compile(
        r"""crypto\s*\.\s*createHash\s*\(\s*(['"])md5\1""",
        re.IGNORECASE
    )

    for match in pattern.finditer(source):
        line_number = source.count("\n", 0, match.start()) + 1

        findings.append({
            "service": service,
            "algorithm": "MD5",
            "key_size": 128,
            "usage": "hash",
            "source": "code",
            "location": f"{input_path.as_posix()}:{line_number}",
            "confidence": "high"
        })

    return findings


def main():
    parser = argparse.ArgumentParser(
        description="JavaScript cryptography source scanner"
    )

    parser.add_argument("--input", required=True)
    parser.add_argument("--service", default="auth-service")
    parser.add_argument("--output", required=True)

    args = parser.parse_args()

    input_path = Path(args.input)
    output_path = Path(args.output)

    if not input_path.exists():
        raise FileNotFoundError(input_path)

    source = input_path.read_text(encoding="utf-8")

    findings = detect_findings(
        source,
        args.service,
        input_path
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)

    output_path.write_text(
        json.dumps(findings, indent=2),
        encoding="utf-8"
    )

    print(f"JavaScript findings: {len(findings)}")
    print(f"Output saved to: {output_path}")


if __name__ == "__main__":
    main()
