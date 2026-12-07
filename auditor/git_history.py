"""Read standard Git pack objects without running Git against an input tree."""

from __future__ import annotations

import hashlib
import struct
import zlib

from .extract import Bounded, Budget, Content

KINDS = {1: "commit", 2: "tree", 3: "blob", 4: "tag"}


def variable(data: bytes, position: int) -> tuple[int, int]:
    value = 0
    for shift in range(0, 64, 7):
        byte = data[position]
        position += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, position
    raise Bounded("Git pack integer exceeds its format limit")


def delta(base: bytes, instructions: bytes, limit: int) -> bytes:
    source_size, position = variable(instructions, 0)
    size, position = variable(instructions, position)
    if source_size != len(base) or size > limit:
        raise Bounded("Git delta exceeded its output limit or has the wrong base")
    output = bytearray()
    while position < len(instructions):
        command = instructions[position]
        position += 1
        if command & 128:
            offset, count = 0, 0
            for bit in range(4):
                if command & (1 << bit):
                    offset |= instructions[position] << (bit * 8)
                    position += 1
            for bit in range(3):
                if command & (1 << (bit + 4)):
                    count |= instructions[position] << (bit * 8)
                    position += 1
            count = count or 65536
            if offset + count > len(base):
                raise Bounded("Git delta copy points outside its base")
            piece = base[offset:offset + count]
        elif command:
            piece = instructions[position:position + command]
            if len(piece) != command:
                raise Bounded("Git delta insert is truncated")
            position += command
        else:
            raise Bounded("Git delta command is invalid")
        if len(output) + len(piece) > size:
            raise Bounded("Git delta exceeds its declared size")
        output.extend(piece)
    if len(output) != size:
        raise Bounded("Git delta output is incomplete")
    return bytes(output)


def pack_contents(data: bytes, budget: Budget):
    if len(data) < 32 or data[:4] != b"PACK":
        yield Content("", "Git history", reason="Invalid Git pack header", skipped=True)
        return
    if hashlib.sha1(data[:-20], usedforsecurity=False).digest() != data[-20:]:
        yield Content("", "Git history", reason="Git pack checksum failed or uses unsupported SHA-256 object IDs",
                      skipped=True)
        return
    version, count = struct.unpack_from(">II", data, 4)
    if version not in {2, 3} or count > budget.limits.archive_entries:
        yield Content("", "Git history", reason="Git pack version or object count exceeds support", skipped=True)
        return
    position = 12
    objects: dict[int | bytes, tuple[str, bytes]] = {}
    retained = 0
    try:
        for index in range(1, count + 1):
            budget.entry()
            offset = position
            first = data[position]
            position += 1
            kind = (first >> 4) & 7
            size = first & 15
            shift = 4
            while first & 128:
                if shift > 60:
                    raise Bounded("Git pack object length exceeds its format limit")
                first = data[position]
                position += 1
                size |= (first & 127) << shift
                shift += 7
            base_ref = None
            if kind == 6:
                byte = data[position]
                position += 1
                distance = byte & 127
                while byte & 128:
                    byte = data[position]
                    position += 1
                    distance = ((distance + 1) << 7) | (byte & 127)
                    if distance > offset:
                        raise Bounded("Git delta offset is outside the pack")
                base_ref = offset - distance
            elif kind == 7:
                base_ref = data[position:position + 20]
                position += 20
            if size > budget.limits.file_bytes:
                raise Bounded("Git pack object exceeds the file size limit")
            reader = zlib.decompressobj()
            with budget.shared.get_lock():
                if size > min(budget.left, budget.shared.value):
                    raise Bounded("Git object exceeds the shared expansion limit")
                budget.left -= size
                budget.shared.value -= size
            body = reader.decompress(memoryview(data)[position:], size + 1)
            if len(body) != size or not reader.eof:
                raise Bounded("Git pack object length is inconsistent")
            position = len(data) - len(reader.unused_data)
            location = f"Git object {index}"
            if base_ref is not None:
                base = objects.get(base_ref)
                if base is None:
                    yield Content(location, "Git history", reason="Git delta base is absent or exceeds the memory cache", skipped=True)
                    continue
                kind_name, base_bytes = base
                _, header_at = variable(body, 0)
                expanded, _ = variable(body, header_at)
                with budget.shared.get_lock():
                    if expanded > min(budget.left, budget.shared.value, budget.limits.file_bytes):
                        raise Bounded("Git delta expansion exceeds the shared byte limit")
                    budget.left -= expanded
                    budget.shared.value -= expanded
                body = delta(base_bytes, body, budget.limits.file_bytes)
            else:
                kind_name = KINDS.get(kind, "")
            if not kind_name:
                yield Content(location, "Git history", reason="Unsupported Git object type", skipped=True)
                continue
            if retained + len(body) <= budget.limits.archive_bytes:
                identifier = hashlib.sha1(usedforsecurity=False)
                identifier.update(f"{kind_name} {len(body)}\0".encode())
                identifier.update(body)
                objects[offset] = objects[identifier.digest()] = (kind_name, body)
                retained += len(body)
            if kind_name == "tree":
                yield Content(location, "Git history", reason="Git tree paths are not mapped to historical blob findings")
            else:
                yield Content(location, "Git history", body.decode("utf-8", "replace"))
        if position != len(data) - 20:
            raise Bounded("Git pack content extends beyond the declared object list")
    except (Bounded, IndexError, zlib.error, OverflowError) as error:
        reason = str(error) if isinstance(error, Bounded) else "Git pack is malformed or truncated"
        yield Content("", "Git history", reason=reason, skipped=True)
