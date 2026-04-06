import argparse
import json

from app.main import run_analysis, run_batch_analysis
from app.ml.model import MODEL_PATH, train_model


def _read_urls_file(path: str) -> list:
    with open(path, "r", encoding="utf-8-sig") as f:
        return [line.strip() for line in f if line.strip() and not line.strip().startswith("#")]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Phishing Detector CLI")
    parser.add_argument("--url", help="Target URL to scan")
    parser.add_argument("--urls-file", help="Path to text file with one URL per line")
    parser.add_argument("--train", action="store_true", help="Train ML model from data/dataset.csv")
    parser.add_argument("--no-report", action="store_true", help="Do not save report.json/batch_report.json")
    return parser


def main() -> None:
    args = build_parser().parse_args()

    if args.train:
        accuracy = train_model()
        print(f"Model trained and saved to {MODEL_PATH}. Accuracy={accuracy:.3f}")
        return

    if args.urls_file:
        urls = _read_urls_file(args.urls_file)
        result = run_batch_analysis(urls, save_output=not args.no_report)
        print(json.dumps(result, indent=2, default=str))
        return

    if not args.url:
        raise SystemExit("Please provide --url, --urls-file, or use --train")

    result = run_analysis(args.url, save_output=not args.no_report)
    print(json.dumps(result, indent=2, default=str))


if __name__ == "__main__":
    main()
