"""ChainGuard command line entry point."""
import argparse
import sys
from .scanner import scan, exceeds_threshold
from .reporter import terminal, write_json, write_html, write_sbom


def main(argv=None):
    parser = argparse.ArgumentParser(prog='chainguard', description='Dependency vulnerability scanner powered by OSV')
    sub = parser.add_subparsers(dest='command', required=True)
    cmd = sub.add_parser('scan', help='Scan a manifest or directory')
    cmd.add_argument('path')
    cmd.add_argument('--json', metavar='FILE')
    cmd.add_argument('--html', metavar='FILE')
    cmd.add_argument('--sbom', metavar='FILE')
    cmd.add_argument('--fail-on', choices=['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'], default='HIGH')
    cmd.add_argument('--no-fail', dest='fail_on', action='store_const', const=None)
    args = parser.parse_args(argv)
    try:
        report = scan(args.path)
        terminal(report)
        for output, writer in ((args.json, write_json), (args.html, write_html), (args.sbom, write_sbom)):
            if output:
                writer(report, output)
        return 1 if args.fail_on and exceeds_threshold(report['findings'], args.fail_on) else 0
    except (OSError, ValueError, RuntimeError) as exc:
        print(f'chainguard: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
