
import argparse
import ast
import json
from pathlib import Path


def get_name(node):
    if isinstance(node, ast.Name):
        return node.id

    if isinstance(node, ast.Attribute):
        parent = get_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr

    return ""


def detect_findings(source, service, input_path):
    tree = ast.parse(source, filename=str(input_path))
    findings = []

    aliases = {"hashlib": "hashlib"}
    direct_imports = {}
    constants = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                aliases[item.asname or item.name] = item.name

        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            for item in node.names:
                direct_imports[item.asname or item.name] = (
                    module, item.name
                )

        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            value = node.value
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]

            if value is not None:
                for target in targets:
                    if isinstance(target, ast.Name):
                        constants[target.id] = value

    def resolve_name(node):
        name = get_name(node)
        parts = name.split(".")

        if parts[0] in aliases:
            parts[0] = aliases[parts[0]]

        if parts[0] in direct_imports and len(parts) == 1:
            module, original = direct_imports[parts[0]]
            return f"{module}.{original}"

        return ".".join(parts)

    def resolve_value(node, depth=0):
        if node is None or depth > 10:
            return None

        if isinstance(node, ast.Constant):
            if isinstance(node.value, int) and not isinstance(node.value, bool):
                return node.value

        if isinstance(node, ast.Name):
            return resolve_value(constants.get(node.id), depth + 1)

        if isinstance(node, ast.UnaryOp) and isinstance(
            node.op, (ast.UAdd, ast.USub)
        ):
            value = resolve_value(node.operand, depth + 1)
            if value is not None:
                return value if isinstance(node.op, ast.UAdd) else -value

        if isinstance(node, ast.BinOp):
            left = resolve_value(node.left, depth + 1)
            right = resolve_value(node.right, depth + 1)

            if left is not None and right is not None:
                try:
                    if isinstance(node.op, ast.Add):
                        return left + right
                    if isinstance(node.op, ast.Sub):
                        return left - right
                    if isinstance(node.op, ast.Mult):
                        return left * right
                    if isinstance(node.op, ast.FloorDiv) and right:
                        return left // right
                except ArithmeticError:
                    return None

        return None

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue

        function = resolve_name(node.func)

        algorithm = None
        key_size = None
        usage = "hash"

        if function in ("hashlib.md5", "md5"):
            algorithm = "MD5"
            key_size = 128

        elif function in ("hashlib.sha1", "sha1"):
            algorithm = "SHA-1"
            key_size = 160

        elif function == "hashlib.new" and node.args:
            value = node.args[0]

            if isinstance(value, ast.Constant):
                name = str(value.value).lower()

                if name == "md5":
                    algorithm, key_size = "MD5", 128
                elif name == "sha1":
                    algorithm, key_size = "SHA-1", 160

        elif function in ("RSA.generate", "rsa.generate"):
            algorithm = "RSA"
            usage = "signature"

            bits = next(
                (
                    keyword.value
                    for keyword in node.keywords
                    if keyword.arg in ("bits", "keysize", "key_size")
                ),
                node.args[0] if node.args else None
            )

            key_size = resolve_value(bits)

        elif function == "DES.new":
            algorithm = "DES"
            key_size = 56
            usage = "encryption"

        if algorithm:
            confidence = "high" if key_size is not None else "low"

            findings.append({
                "service": service,
                "algorithm": algorithm,
                "key_size": key_size,
                "usage": usage,
                "source": "code",
                "location": (
                    f"{input_path.as_posix()}:{node.lineno}"
                ),
                "confidence": confidence
            })

    findings.sort(
        key=lambda item: int(item["location"].rsplit(":", 1)[1])
    )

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

    output_path.parent.mkdir(parents=True, exist_ok=True)

    output_path.write_text(
        json.dumps(findings, indent=2),
        encoding="utf-8"
    )

    print(f"Scan completed. Findings: {len(findings)}")
    print(f"Output saved to: {output_path}")


if __name__ == "__main__":
    main()
