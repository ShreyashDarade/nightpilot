"""Build-time model pre-fetch. Run ONCE while building the image (network allowed), never at run time:

    python -m triagepilot.retrieval.prefetch [--model NAME] [--revision SHA] [--out DIR]

With --out the weights are saved to DIR; set TRIAGEPILOT_EMBED_MODEL_PATH=DIR at run time. Without --out they
go to the normal Hugging Face cache. Pin --revision to a reviewed commit for reproducibility (spec 8.2).
"""

from __future__ import annotations

import argparse

from .index import DEFAULT_ST_MODEL, SentenceTransformerEmbedder


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default=DEFAULT_ST_MODEL)
    ap.add_argument("--revision", default=None)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    emb = SentenceTransformerEmbedder(args.model, args.revision, allow_download=True)
    if args.out:
        emb._m.save(args.out)
    print(f"ready: {emb.name}")


if __name__ == "__main__":
    main()
