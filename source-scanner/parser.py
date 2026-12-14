
import argparse
import json
import re
from pathlib import Path

from tree_sitter_language_pack import get_parser


def walk(node):
    yield node
    for child in node.children:
        yield from walk(child)


def get_text(source, node):
    return source[node.start_byte:node.end_byte].decode("utf-8")


def detect_findings(source, root, service):
    findings = []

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

        if function_text == "hashlib.md5":
            algorithm = "MD5"

        elif function_text == "hashlib.sha1":
            algorithm = "SHA-1"

        elif function_text == "RSA.generate":
            algorithm = "RSA"
            usage = "signature"
            match = re.search(r"RSA\.generate\(\s*(\d+)", call_text)
            if match:
                key_size = int(match.group(1))

        elif function_text == "DES.new":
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
                "location": f"sample_vulnerable.py:{node.start_point.row + 1}",
                "confidence": "high"
            })

    return findings



def main():
    parser = argparse.ArgumentParser(
        description="Tree-sitter Python cryptography source scanner"
    )

    parser.add_argument("--input", default="sample_vulnerable.py")
    parser.add_argument("--service", default="auth-service")
    parser.add_argument("--output", default="out/source.json")

    args = parser.parse_args()

    input_path = Path(args.input)
    output_path = Path(args.output)

    if not input_path.exists():
        raise FileNotFoundError(f"Input file not found: {input_path}")

    original_source = input_path.read_bytes()

    # Keep the original file unchanged.
    # Correct accidental indentation in a temporary copy for parsing.
    source_text = original_source.decode("utf-8-sig")
    normalized_text = re.sub(
        r"(?m)^ (?=def )",
        "",
        source_text
    )
    source = normalized_text.encode("utf-8")

    tree_parser = get_parser("python")
    tree = tree_parser.parse(source)

    if tree.root_node.has_error:
        raise SyntaxError(
            "Could not parse the Python source. Check the input file syntax."
        )

    findings = detect_findings(source, tree.root_node, args.service)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(findings, indent=2),
        encoding="utf-8"
    )

    print(f"Scan completed. Findings: {len(findings)}")
    print(f"Output saved to: {output_path}")


if __name__ == "__main__":
    main()
