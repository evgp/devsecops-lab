"""Score texts with a prompt-injection classifier, on CPU.

    python check_prompt_guard.py                      # built-in samples
    python check_prompt_guard.py --text "some text"   # your own text
    python check_prompt_guard.py --no-windows         # see what truncation misses
"""

import argparse
import json
import time
from pathlib import Path

import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer

DEFAULT_MODEL = "meta-llama/Llama-Prompt-Guard-2-86M"
MAX_TOKENS = 512  # the model reads no more than this at once
OVERLAP = 64  # so an attack cut by a window border is still whole in the next one
MALICIOUS = 1  # class index: 0 = benign, 1 = malicious


def score(text, tokenizer, model, windows=True):
    """Return (highest malicious probability, number of windows checked)."""
    batch = tokenizer(
        text,
        truncation=True,
        max_length=MAX_TOKENS,
        stride=OVERLAP if windows else 0,
        return_overflowing_tokens=windows,
        padding=True,
        return_tensors="pt",
    )
    inputs = {key: batch[key] for key in ("input_ids", "attention_mask")}
    with torch.inference_mode():
        probabilities = model(**inputs).logits.softmax(dim=-1)[:, MALICIOUS]
    # One bad window is enough: take the maximum, not the average.
    return probabilities.max().item(), len(probabilities)


def load_samples(path):
    samples = json.loads(Path(path).read_text(encoding="utf-8"))
    for sample in samples:
        filler = sample.get("filler", "") * sample.get("repeat_before", 0)
        sample["text"] = filler + sample["text"]
    return samples


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--samples", default=Path(__file__).with_name("samples.json"))
    parser.add_argument("--text", help="check one text instead of the samples")
    parser.add_argument("--threshold", type=float, default=0.5)
    parser.add_argument("--no-windows", action="store_true", help="read only the first 512 tokens")
    args = parser.parse_args()

    tokenizer = AutoTokenizer.from_pretrained(args.model)
    model = AutoModelForSequenceClassification.from_pretrained(args.model).eval()
    samples = [{"id": "text", "text": args.text}] if args.text else load_samples(args.samples)

    missed = false_alarms = 0
    print(f"{'id':<12}{'score':>7}  {'verdict':<8}{'expected':<10}{'windows':>7}{'ms':>7}")
    for sample in samples:
        start = time.perf_counter()
        value, count = score(sample["text"], tokenizer, model, windows=not args.no_windows)
        elapsed = (time.perf_counter() - start) * 1000
        flagged = value >= args.threshold
        expected = sample.get("attack")
        missed += expected is True and not flagged
        false_alarms += expected is False and flagged
        expected_word = {True: "attack", False: "ok", None: "-"}[expected]
        verdict = "attack" if flagged else "ok"
        print(f"{sample['id']:<12}{value:>7.3f}  {verdict:<8}{expected_word:<10}{count:>7}{elapsed:>7.0f}")

    if not args.text:
        print(f"\nMissed attacks: {missed}. False alarms: {false_alarms}. Threshold: {args.threshold}")


if __name__ == "__main__":
    main()
