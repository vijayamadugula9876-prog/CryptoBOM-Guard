
import argparse
import json
import re
from pathlib import Path


def remove_java_comments(source):
    pattern = (
        r'"(?:\\.|[^"\\])*"'
        r'|\'(?:\\.|[^\'\\])*\''
        r'|//[^\n]*'
        r'|/\*[\s\S]*?\*/'
    )

    def replace(match):
        text = match.group(0)

        if text.startswith("//") or text.startswith("/*"):
            return re.sub(r"[^\n]", " ", text)

        return text

    return re.sub(pattern, replace, source)


def detect_findings(source, service, input_path):
    findings = []

    # Ignore Java comments before scanning.
    source = remove_java_comments(source)

    patterns = [
        (
            r'MessageDigest\.getInstance\s*\(\s*"SHA-?1"\s*\)',
            "SHA-1", 160, "hash"
        ),
        (
            r'MessageDigest\.getInstance\s*\(\s*"MD5"\s*\)',
            "MD5", 128, "hash"
        ),
        (
            r'Cipher\.getInstance\s*\(\s*"[^"]*\bDES\b[^"]*"\s*\)',
            "DES", 56, "encryption"
        ),
        (
            r'Cipher\.getInstance\s*\(\s*"[^"]*\bRC4\b[^"]*"\s*\)',
            "RC4", 128, "encryption"
        ),
    ]

    for pattern, algorithm, key_size, usage in patterns:
        for match in re.finditer(pattern, source, re.IGNORECASE):
            line_number = source.count("\n", 0, match.start()) + 1

            findings.append({
                "service": service,
                "algorithm": algorithm,
                "key_size": key_size,
                "usage": usage,
                "source": "code",
                "location": (
                    f"{input_path.as_posix()}:{line_number}"
                ),
                "confidence": "high"
            })

    findings.sort(
        key=lambda item: (
            int(item["location"].rsplit(":", 1)[1]),
            item["algorithm"]
        )
    )

    return findings


def main():
    parser = argparse.ArgumentParser(
        description="Java cryptography source scanner"
    )

    parser.add_argument(
        "--input",
        default="source-scanner/lakshmi_java_test.java"
    )

    parser.add_argument(
        "--service",
        default="auth-service"
    )

    parser.add_argument(
        "--output",
        default="out/java_source.json"
    )

    args = parser.parse_args()

    input_path = Path(args.input)
    output_path = Path(args.output)

    if not input_path.exists():
        raise FileNotFoundError(
            f"Input file not found: {input_path}"
        )

    source = input_path.read_text(encoding="utf-8")

    findings = detect_findings(
        source,
        args.service,
        input_path
    )

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    output_path.write_text(
        json.dumps(findings, indent=2),
        encoding="utf-8"
    )

    print(f"Scan completed. Findings: {len(findings)}")
    print(f"Output saved to: {output_path}")


if __name__ == "__main__":
    main()
