
import argparse
import ast
import json
from pathlib import Path


def get_name(node):
    """Return the dotted name of a function or attribute."""
    if isinstance(node, ast.Name):
        return node.id

    if isinstance(node, ast.Attribute):
        parent = get_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr

    return ""


def detect_findings(source, service, input_path):
    tree = ast.parse(source, filename=str(input_path))
    findings = []

    aliases = {
        "hashlib": "hashlib",
        "RSA": "RSA",
        "DES": "DES",
    }

    direct_imports = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                aliases[item.asname or item.name] = item.name

        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            for item in node.names:
                direct_imports[item.asname or item.name] = (
                    module,
                    item.name
                )

    def resolve_name(node):
        name = get_name(node)
        parts = name.split(".")

        if parts[0] in aliases:
            parts[0] = aliases[parts[0]]

        if parts[0] in direct_imports and len(parts) == 1:
            module, original = direct_imports[parts[0]]
            return f"{module}.{original}"

        return ".".join(parts)

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue

        function = resolve_name(node.func)

        algorithm = None
        key_size = None
        usage = "hash"

        # MD5
        if function in ("hashlib.md5", "md5"):
            algorithm = "MD5"
            key_size = 128

        # SHA-1
        elif function in ("hashlib.sha1", "sha1"):
            algorithm = "SHA-1"
            key_size = 160

        # hashlib.new("md5") or hashlib.new("sha1")
        elif function == "hashlib.new" and node.args:
            first_arg = node.args[0]

            if isinstance(first_arg, ast.Constant):
                value = str(first_arg.value).lower()

                if value == "md5":
                    algorithm = "MD5"
                    key_size = 128

                elif value == "sha1":
                    algorithm = "SHA-1"
                    key_size = 160

        # RSA weak key
        elif function in ("RSA.generate", "rsa.generate"):
            algorithm = "RSA"
            usage = "signature"

            bits = next(
                (
                    keyword.value
                    for keyword in node.keywords
                    if keyword.arg == "bits"
                ),
                node.args[0] if node.args else None
            )

            if isinstance(bits, ast.Constant) and isinstance(bits.value, int):
                key_size = bits.value

        # DES
        elif function == "DES.new":
            algorithm = "DES"
            key_size = 56
            usage = "encryption"

        if algorithm:
            findings.append({
                "service": service,
                "algorithm": algorithm,
                "key_size": key_size,
                "usage": usage,
                "source": "code",
                "location": (
                    f"{input_path.as_posix()}:"
                    f"{node.lineno}"
                ),
                "confidence": "high"
            })

    findings.sort(key=lambda item: int(item["location"].rsplit(":", 1)[1]))

    return findings


def main():
    parser = argparse.ArgumentParser(
        description="Python AST cryptography source scanner"
    )

    parser.add_argument(
        "--input",
        default="testrepo/sample_vulnerable.py"
    )

    parser.add_argument(
        "--service",
        default="auth-service"
    )

    parser.add_argument(
        "--output",
        default="out/source.json"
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
