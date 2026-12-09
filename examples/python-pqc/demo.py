#!/usr/bin/env python3
"""End-to-end Python post-quantum (.Aran AES-GCM-DET + ML-KEM-768) example."""

import os
import tempfile

from aran_core import AranFileDefine, mlkem


def main() -> None:
    ek_b64, dk_b64 = mlkem.generate_keypair("ml-kem-768")
    block_key = os.urandom(32)
    payload = b"Hello from Aran Python SDK with AES-GCM-DET + ML-KEM-768!\n" * 40

    with tempfile.TemporaryDirectory() as tmp:
        pool_dir = os.path.join(tmp, "meta")
        manifest_path = os.path.join(tmp, "demo.txt.Aran")

        writer = AranFileDefine(
            key=block_key,
            method="AES-GCM-DET",
            block_size=1024,
            storage_path=pool_dir,
        )
        writer.write(payload)
        writer.save_file(
            manifest_path,
            kem_public_key=ek_b64,
            kem="ml-kem-768",
        )

        reader = AranFileDefine(storage_path=pool_dir)
        reader.load_file(manifest_path, kem_private_key=dk_b64)
        recovered = reader.read(len(payload))
        assert recovered == payload, f"mismatch: {len(recovered)} != {len(payload)}"
        print(
            f"Python PQC demo OK: {len(recovered)} bytes verified, "
            f"{len(reader.block_list)} blocks in {pool_dir}"
        )


if __name__ == "__main__":
    main()
