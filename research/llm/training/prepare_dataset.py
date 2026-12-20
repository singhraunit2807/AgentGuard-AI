import json
from pathlib import Path
from collections import Counter
import pyarrow.parquet as pq

raw = Path("llm/datasets/raw")
out = Path("llm/datasets/processed")
out.mkdir(parents=True, exist_ok=True)

def prepare(split):
    rows = pq.read_table(raw / f"prompt_{split}.parquet").to_pylist()
    data = {}

    for row in rows:
        text = row["text"].strip()
        label = int(row["label"])
        if not text or label not in (0, 1):
            continue
        key = " ".join(text.lower().split())
        data[key] = {
            "text": text,
            "label": label,
            "verdict": "PROMPT_INJECTION" if label else "BENIGN"
        }

    return data

train = prepare("train")
test = prepare("test")

for key in test:
    train.pop(key, None)

for name, data in [("train", train), ("test", test)]:
    with (out / f"{name}.jsonl").open("w", encoding="utf-8") as f:
        for row in data.values():
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

    print(name, "samples:", len(data))
    print("Labels:", dict(Counter(r["verdict"] for r in data.values())))

print("SUCCESS: Dataset prepared")
