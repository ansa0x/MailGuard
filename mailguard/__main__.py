import argparse
import json
from pathlib import Path
from .agent import EmailAgent


def main():
    parser = argparse.ArgumentParser(description='MailGuard simulated email assistant')
    parser.add_argument('request')
    args = parser.parse_args()
    try:
        from dotenv import load_dotenv
    except ImportError:
        parser.exit(1, 'Missing dependencies. Install requirements.txt first.\n')
    load_dotenv(Path(__file__).resolve().parent.parent / '.env', override=False)
    result = EmailAgent().run(args.request)
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result['status'] == 'completed' else 1)


if __name__ == '__main__':
    main()
