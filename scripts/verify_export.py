"""Standalone offline CLI utility to verify exported audit log bundles."""

import argparse
import json
import sys
from pathlib import Path

from app.services.export_verifier import verify_export_bundle


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Independently verify an exported Audit Log Service bundle without DB access."
    )
    parser.add_argument("--bundle", required=True, type=Path, help="Path to exported JSON bundle")
    parser.add_argument(
        "--public-key",
        required=False,
        default=None,
        help="Trusted Ed25519 public key (base64). Defaults to bundle.publicKeyB64 if omitted.",
    )
    args = parser.parse_args()

    bundle_data = json.loads(args.bundle.read_text(encoding="utf-8"))
    result = verify_export_bundle(bundle_data, trusted_public_key_b64=args.public_key)
    print(json.dumps(result.model_dump(by_alias=True), indent=2))
    return 0 if result.valid else 1


if __name__ == "__main__":
    sys.exit(main())
