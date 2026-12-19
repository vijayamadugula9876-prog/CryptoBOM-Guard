import sys
from cyclonedx.validation.json import JsonStrictValidator
from cyclonedx.schema import SchemaVersion

error = JsonStrictValidator(SchemaVersion.V1_6).validate_str(open("out/cbom.json").read())
if error:
    sys.exit(f"CBOM is NOT valid CycloneDX 1.6:\n{error}")
print("CBOM is valid CycloneDX 1.6")
