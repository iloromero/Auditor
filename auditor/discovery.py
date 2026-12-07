"""Discover local model catalogs over a fixed set of read-only HTTP routes."""

import json
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
import ipaddress

from .model import PRIVATE_NETWORKS, Endpoint, EndpointClient, ModelError, advertised_lanes, key_path

# Common default ports: Ollama, vLLM/OpenAI-compatible servers, llama.cpp, LM Studio.
PORTS = (11434, 8000, 8080, 1234, 5000, 5001)


def neighbors() -> set[str]:
    try:
        proc = subprocess.run(["ip", "-j", "-4", "neigh", "show"], check=True, capture_output=True, timeout=2)
        records = json.loads(proc.stdout)
    except (OSError, ValueError, subprocess.SubprocessError):
        return set()
    local = set()
    for row in records:
        try:
            address = ipaddress.ip_address(row.get("dst", ""))
        except ValueError:
            continue
        if any(address in net for net in PRIVATE_NETWORKS) and "lladdr" in row:
            local.add(str(address))
    return local


def probe(target: tuple[str, int, str, str | None]) -> list[dict]:
    host, port, hint, key = target
    try:
        endpoint = Endpoint("Discovery", host, port, "catalog", protocol=hint, key_file=key_path(key))
        client = EndpointClient(endpoint, deadline=1.2)
    except ModelError:
        return []
    try:
        catalog = client.json("GET", "/v1/models", retries=0)
        ids = [row["id"] for row in catalog.get("data", [])
               if isinstance(row, dict) and isinstance(row.get("id"), str)
               and re.fullmatch(r"[-A-Za-z0-9._:/]{1,100}", row["id"])]
        if not ids:
            return []
        protocol = hint
        if hint != "ollama":
            try:
                if isinstance(client.json("GET", "/api/version", retries=0).get("version"), str):
                    protocol = "ollama"
            except ModelError:
                pass
        # Model catalogs sometimes advertise a per-model cap. Server caps still apply.
        cap = client.server_capacity(catalog)
        models = []
        for identity in ids[:50]:
            limits = [value for value in (cap, advertised_lanes(catalog, identity)) if value]
            models.append({"host": host, "port": port, "protocol": protocol, "model": identity,
                           "capacity": min(limits) if limits else None})
        return models
    except (ModelError, TypeError):
        return []
    finally:
        client.close()


def discover(configured_targets: list[list]) -> list[dict]:
    if not isinstance(configured_targets, list) or len(configured_targets) > 3:
        raise ValueError("Invalid discovery targets")
    targets = {}
    for host, port, protocol, *key in configured_targets:
        Endpoint("Discovery", host, port, "catalog", protocol=protocol, key_file=key_path(key[0] if key else None))
        targets[host, port] = (protocol, key[0] if key else None)
    for host in ["127.0.0.1", *sorted(neighbors())[:64]]:
        for port in PORTS:
            targets.setdefault((host, port), ("ollama" if port == 11434 else "openai", None))
    with ThreadPoolExecutor(max_workers=32) as executor:
        results = executor.map(probe, [(host, port, protocol, key) for (host, port), (protocol, key) in targets.items()])
        return [row for result in results for row in result][:250]


if __name__ == "__main__":
    print(json.dumps({"items": discover(json.loads(sys.argv[1]))}, separators=(",", ":")))
