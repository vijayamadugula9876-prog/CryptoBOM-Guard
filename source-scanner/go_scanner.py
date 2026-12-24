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


def get_variables(source):
    text = source.decode("utf-8")
    variables = {}

    patterns = [
        r'\b(?:const|var)\s+(\w+)(?:\s+\w+)?\s*=\s*(\d+|\w+)',
        r'(?m)^\s*(\w+)\s*:=\s*(\d+|\w+)',
        r'(?m)^\s*(\w+)\s*=\s*(\d+|\w+)'
    ]

    assignments = []

    for pattern in patterns:
        assignments.extend(re.findall(pattern, text))

    for _ in range(10):
        changed = False

        for name, value in assignments:
            if value.isdigit():
                number = int(value)
            elif value in variables:
                number = variables[value]
            else:
                continue

            if variables.get(name) != number:
                variables[name] = number
                changed = True

        if not changed:
            break

    return variables


def detect_findings(source, root, service, input_path):
    findings = []
    variables = get_variables(source)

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
        confidence = "high"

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

        elif function_text == "des.NewTripleDESCipher":
            algorithm = "3DES"
            key_size = 168
            usage = "encryption"

        elif function_text == "rc4.NewCipher":
            algorithm = "RC4"
            key_size = 128
            usage = "encryption"

        elif function_text == "rsa.GenerateKey":
            algorithm = "RSA"
            usage = "signature"

            match = re.search(
                r"rsa\.GenerateKey\s*\(\s*[^,]+,\s*(\d+|\w+)",
                call_text
            )

            if match:
                value = match.group(1)

                if value.isdigit():
                    key_size = int(value)
                else:
                    key_size = variables.get(value)

            if key_size is None:
                confidence = "low"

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
    arg_parser = argparse.ArgumentParser()

    arg_parser.add_argument(
        "--input",
        default="testrepo/sample_vulnerable.go"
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
