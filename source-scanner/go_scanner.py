
import argparse
import json
import re
from pathlib import Path

import tree_sitter_go as tsg
from tree_sitter import Language, Parser


def walk(node):
    yield node
    for child in node.children:
        yield from walk(child)


def detect_findings(source, root, service, input_path):
    findings = []

    for node in walk(root):
        if node.type != "call_expression":
            continue

        function = node.child_by_field_name("function")

        if function is None:
            continue

        function_text = source[
            function.start_byte:function.end_byte
        ].decode("utf-8")

        call_text = source[
            node.start_byte:node.end_byte
        ].decode("utf-8")

        algorithm = None
        key_size = None
        usage = "hash"

        if function_text == "md5.Sum":
            algorithm = "MD5"
            key_size = 128

        elif function_text == "sha1.Sum":
            algorithm = "SHA-1"
            key_size = 160

        elif function_text == "des.NewCipher":
            algorithm = "DES"
            key_size = 56
            usage = "encryption"

        elif function_text == "rsa.GenerateKey":
            match = re.search(
                r"rsa\.GenerateKey\s*\(\s*[^,]+,\s*(\d+)",
                call_text
            )

            if match:
                algorithm = "RSA"
                key_size = int(match.group(1))
                usage = "signature"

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
                "confidence": "high"
            })

    return findings


def main():
    arg_parser = argparse.ArgumentParser()

    arg_parser.add_argument(
        "--input",
        default="source-scanner/results/sample_vulnerable.go"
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
        raise FileNotFoundError(input_path)

    source = input_path.read_bytes()

    language = Language(tsg.language())
    parser = Parser(language)
    tree = parser.parse(source)

    if tree.root_node.has_error:
        raise SyntaxError("Invalid Go source")

    findings = detect_findings(
        source,
        tree.root_node,
        args.service,
        input_path
    )

    if output_path.exists():
        existing = json.loads(
            output_path.read_text(encoding="utf-8")
        )
    else:
        existing = []

    # Remove previous Go findings to avoid duplicates
    existing = [
        item for item in existing
        if ".go:" not in item.get("location", "")
    ]

    combined = existing + findings

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    output_path.write_text(
        json.dumps(combined, indent=2),
        encoding="utf-8"
    )

    print(f"Go findings: {len(findings)}")
    print(f"Total findings: {len(combined)}")
    print(f"Saved to: {output_path}")


if __name__ == "__main__":
    main()
