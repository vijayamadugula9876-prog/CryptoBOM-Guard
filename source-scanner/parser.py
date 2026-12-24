import argparse
import ast
import json
import re
from pathlib import Path

import tree_sitter_python as tsp
from tree_sitter import Language, Parser


def walk(node):
    yield node
    for child in node.children:
        yield from walk(child)


def get_text(source, node):
    return source[node.start_byte:node.end_byte].decode("utf-8")


def get_variables(source):
    tree = ast.parse(source.decode("utf-8-sig"))
    variables = {}

    for _ in range(10):
        changed = False

        for node in ast.walk(tree):
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = (
                    node.targets if isinstance(node, ast.Assign)
                    else [node.target]
                )
                value = node.value

                if isinstance(value, ast.Constant) and type(value.value) is int:
                    number = value.value
                elif isinstance(value, ast.Name) and value.id in variables:
                    number = variables[value.id]
                else:
                    continue

                for target in targets:
                    if isinstance(target, ast.Name):
                        if variables.get(target.id) != number:
                            variables[target.id] = number
                            changed = True

        if not changed:
            break

    return variables


def get_rsa_size(call_text, variables):
    try:
        call = ast.parse(call_text, mode="eval").body
    except SyntaxError:
        return None

    if not isinstance(call, ast.Call):
        return None

    for keyword in call.keywords:
        if keyword.arg in ("bits", "keysize", "key_size"):
            value = keyword.value

            if isinstance(value, ast.Constant) and type(value.value) is int:
                return value.value

            if isinstance(value, ast.Name):
                return variables.get(value.id)

            return None

    if call.args:
        value = call.args[0]

        if isinstance(value, ast.Constant) and type(value.value) is int:
            return value.value

        if isinstance(value, ast.Name):
            return variables.get(value.id)

    return None


def detect_findings(source, root, service, input_path):
    findings = []
    source_text = source.decode("utf-8-sig")

    direct_md5_import = bool(
        re.search(
            r"from\s+hashlib\s+import\s+[^#\n]*\bmd5\b",
            source_text
        )
    )

    variables = get_variables(source)

    for node in walk(root):
        if node.type != "call":
            continue

        function_node = node.child_by_field_name("function")

        if function_node is None:
            continue

        function_text = get_text(source, function_node).strip()
        call_text = get_text(source, node)

        algorithm = None
        key_size = None
        usage = "hash"
        confidence = "high"

        if function_text in ("hashlib.md5", "h.md5"):
            algorithm = "MD5"
            key_size = 128

        elif function_text == "md5" and direct_md5_import:
            algorithm = "MD5"
            key_size = 128

        elif function_text in ("hashlib.sha1", "sha1"):
            algorithm = "SHA-1"
            key_size = 160

        elif function_text == "hashlib.new":
            if re.search(r"""['"]md5['"]""", call_text, re.I):
                algorithm = "MD5"
                key_size = 128

            elif re.search(r"""['"]sha1['"]""", call_text, re.I):
                algorithm = "SHA-1"
                key_size = 160

        elif function_text in ("RSA.generate", "rsa.generate"):
            algorithm = "RSA"
            usage = "signature"
            key_size = get_rsa_size(call_text, variables)

            if key_size is None:
                confidence = "low"

        elif function_text == "DES.new":
            algorithm = "DES"
            key_size = 56
            usage = "encryption"

        elif function_text == "DES3.new":
            algorithm = "3DES"
            key_size = 168
            usage = "encryption"

        elif function_text == "AES.new":
            if re.search(r"AES\.MODE_ECB", call_text):
                algorithm = "AES-ECB"
                key_size = None
                usage = "encryption"
                confidence = "medium"

        if algorithm:
            findings.append({
                "service": service,
                "algorithm": algorithm,
                "key_size": key_size,
                "usage": usage,
                "source": "code",
                "location": (
                    f"{input_path.as_posix()}:"
                    f"{node.start_point.row + 1}"
                ),
                "confidence": confidence
            })

    return findings


def main():
    arg_parser = argparse.ArgumentParser(
        description="Tree-sitter Python cryptography source scanner"
    )

    arg_parser.add_argument(
        "--input",
        default="testrepo/sample_vulnerable.py"
    )

    arg_parser.add_argument(
        "--service",
        default="auth-service"
    )

    arg_parser.add_argument(
        "--output",
        default="out/source.json"
    )

    args = arg_parser.parse_args()

    input_path = Path(args.input)
    output_path = Path(args.output)

    if not input_path.exists():
        raise FileNotFoundError(
            f"Input file not found: {input_path}"
        )

    source = input_path.read_bytes()

    language = Language(tsp.language())
    tree_parser = Parser(language)
    tree = tree_parser.parse(source)

    if tree.root_node.has_error:
        raise SyntaxError(
            "Could not parse the Python source. "
            "Check the input file syntax."
        )

    findings = detect_findings(
        source,
        tree.root_node,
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
