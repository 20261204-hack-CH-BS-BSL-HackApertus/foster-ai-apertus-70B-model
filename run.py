"""Verify a local 70B snapshot, serve it over loopback, or run a private request on stdin."""
import argparse
import ipaddress
import json
import sys
from pathlib import Path

from model import NativeModel, release, verify_files
from server import MAX_BODY_BYTES, make_server, read_request


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['verify', 'serve', 'generate'])
    parser.add_argument('--snapshot', required=True, type=Path)
    parser.add_argument('--profile', choices=['cpu-bf16', 'cuda-nf4'], default='cpu-bf16')
    parser.add_argument('--threads', type=int, default=1, help='Threads for native BF16 CPU execution')
    parser.add_argument('--port', type=int, help='Required for the loopback service')
    args = parser.parse_args()
    if args.action == 'verify':
        verify_files(args.snapshot, release())
        print('Pinned 70B snapshot verified.')
        return
    if args.action == 'serve' and not (args.port and 1 <= args.port <= 65535):
        parser.error('serve requires a --port from 1 to 65535')
    if args.action == 'generate':
        body = sys.stdin.buffer.read(MAX_BODY_BYTES + 1)
        if len(body) > MAX_BODY_BYTES:
            parser.error('Input exceeds the request size budget')
        messages, limit = read_request(body)
    backend = NativeModel(args.snapshot, args.profile, args.threads)
    if args.action == 'generate':
        text, reason, input_tokens, output_tokens = backend.generate(messages, limit)
        print(json.dumps(dict(text=text, finish_reason=reason, prompt_tokens=input_tokens,
                              completion_tokens=output_tokens), ensure_ascii=False))
        return
    with make_server(backend, args.port) as http:
        assert ipaddress.ip_address(http.server_address[0]).is_loopback
        http.serve_forever()


if __name__ == '__main__':
    main()
