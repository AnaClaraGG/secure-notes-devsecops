import argparse
import json
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("category")
    parser.add_argument("exit_code", type=int)
    parser.add_argument("message")
    parser.add_argument("--reports-dir", default="reports")
    args = parser.parse_args()

    status_directory = Path(args.reports_dir) / "status"
    status_directory.mkdir(parents=True, exist_ok=True)
    status = {
        "category": args.category,
        "tool_exit_code": args.exit_code,
        "message": args.message,
    }
    destination = status_directory / f"{args.category}.json"
    destination.write_text(
        json.dumps(status, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
