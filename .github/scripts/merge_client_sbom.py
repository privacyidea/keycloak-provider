#!/usr/bin/env python3
"""Add the libraries that the java-client bundles to the SBOM of the provider.

The jar of the provider bundles the java-client, and the jar of the java-client bundles OkHttp, Okio, Gson and the
Kotlin stdlib. The SBOM of the provider does not show these libraries, because the java-client pom does not declare
them after the shading. The java-client build makes its own SBOM with them. This script copies its components and
their dependencies into the SBOM of the provider.

The jar of the provider bundles only the java-client (see the artifactSet of maven-shade-plugin in pom.xml). If the
SBOM of the provider lists any other component, the script stops, because the jar does not have that library.

Usage: merge_client_sbom.py <SBOM of the provider> <SBOM of the java-client> <output file>
"""
import json
import sys
from typing import NoReturn


def fail(message: str) -> NoReturn:
    print("::error::" + message, file=sys.stderr)
    sys.exit(1)


def merge(provider: dict, client: dict) -> dict:
    client_ref = client["metadata"]["component"]["bom-ref"]
    components = provider.setdefault("components", [])
    refs = [component["bom-ref"] for component in components]
    if client_ref not in refs:
        fail("The SBOM of the provider has no component " + client_ref + ". The java-client that was built is not the "
             "version in pom.xml.")
    others = sorted(ref for ref in refs if ref != client_ref)
    if others:
        fail("The SBOM of the provider lists libraries that the jar does not bundle: " + ", ".join(others) + ". "
             "Give them the scope provided or test, or bundle them and change this script.")

    known = set(refs)
    for component in client.get("components", []):
        if component["bom-ref"] not in known:
            components.append(component)
            known.add(component["bom-ref"])

    dependencies = provider.setdefault("dependencies", [])
    by_ref = {dependency["ref"]: dependency for dependency in dependencies}
    for dependency in client.get("dependencies", []):
        existing = by_ref.get(dependency["ref"])
        if existing is None:
            dependencies.append(dependency)
            by_ref[dependency["ref"]] = dependency
        else:
            existing["dependsOn"] = sorted(set(existing.get("dependsOn", [])) | set(dependency.get("dependsOn", [])))
    return provider


def main() -> None:
    if len(sys.argv) != 4:
        fail("Usage: merge_client_sbom.py <SBOM of the provider> <SBOM of the java-client> <output file>")
    try:
        with open(sys.argv[2], encoding="utf-8") as file:
            client = json.load(file)
    except FileNotFoundError:
        fail("The SBOM of the java-client is missing: " + sys.argv[2] + ". The java-client makes it from version "
             "1.7.0. Update the submodule java-client.")
    with open(sys.argv[1], encoding="utf-8") as file:
        provider = json.load(file)
    merged = merge(provider, client)
    with open(sys.argv[3], "w", encoding="utf-8") as file:
        json.dump(merged, file, indent=2)
        file.write("\n")


if __name__ == "__main__":
    main()
