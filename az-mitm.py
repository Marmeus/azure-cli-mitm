#!/usr/bin/env python3
"""Azure CLI MITM proxy — intercept and modify Authorization headers by host."""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path
from typing import NamedTuple

from mitmproxy import http, options
from mitmproxy.certs import CertStore
from mitmproxy.options import CONF_BASENAME
from mitmproxy.tools.dump import DumpMaster

TOKEN_KEYS = (
    "MANAGEMENT_TOKEN",
    "GRAPH_TOKEN",
    "VAULT_TOKEN",
    "STORAGE_TOKEN",
)

CLI_TOKEN_FLAGS = {
    "management_token": "MANAGEMENT_TOKEN",
    "graph_token": "GRAPH_TOKEN",
    "vault_token": "VAULT_TOKEN",
    "storage_token": "STORAGE_TOKEN",
}


class HostRule(NamedTuple):
    token_key: str
    suffixes: tuple[str, ...]


HOST_RULES: tuple[HostRule, ...] = (
    HostRule("MANAGEMENT_TOKEN", (".management.azure.com",)),
    HostRule("GRAPH_TOKEN", (".graph.microsoft.com",)),
    HostRule("VAULT_TOKEN", (".vault.azure.net",)),
    HostRule(
        "STORAGE_TOKEN",
        (
            ".storage.azure.com",
            ".blob.core.windows.net",
            ".file.core.windows.net",
            ".dfs.core.windows.net",
        ),
    ),
)


def match_host(host: str) -> str | None:
    host = host.lower()
    for rule in HOST_RULES:
        for suffix in rule.suffixes:
            if host == suffix[1:] or host.endswith(suffix):
                return rule.token_key
    return None


def load_config(path: Path) -> dict[str, str]:
    tokens: dict[str, str] = {key: "" for key in TOKEN_KEYS}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if key in tokens:
            tokens[key] = value.strip()
    return tokens


def merge_tokens(config: dict[str, str], cli_overrides: dict[str, str]) -> dict[str, str | None]:
    merged = dict(config)
    merged.update(cli_overrides)
    return merged


def ensure_certs(cert_dir: Path) -> Path:
    cert_dir = cert_dir.expanduser().resolve()
    cert_dir.mkdir(parents=True, exist_ok=True)
    ca_file = cert_dir / f"{CONF_BASENAME}-ca.pem"
    if not ca_file.exists():
        CertStore.create_store(cert_dir, CONF_BASENAME, key_size=2048)
    cacert = cert_dir / "cacert.pem"
    ca_cert = cert_dir / f"{CONF_BASENAME}-ca-cert.pem"
    if ca_cert.exists():
        cacert.write_bytes(ca_cert.read_bytes())
    return cacert


def generate_certs(output_dir: Path) -> Path:
    output_dir = output_dir.expanduser().resolve()
    cacert = ensure_certs(output_dir)
    print(f"CA certificate written to: {cacert}", file=sys.stderr)
    print(f"Certificate store directory: {output_dir}", file=sys.stderr)
    print(file=sys.stderr)
    print("Set these environment variables for Azure CLI:", file=sys.stderr)
    print(f'  export REQUESTS_CA_BUNDLE="{cacert}"', file=sys.stderr)
    print('  export HTTPS_PROXY="http://127.0.0.1:8080"', file=sys.stderr)
    print('  export HTTP_PROXY="http://127.0.0.1:8080"', file=sys.stderr)
    return cacert


class AzureTokenAddon:
    def __init__(self, tokens: dict[str, str | None], verbose: bool = False) -> None:
        self.tokens = tokens
        self.verbose = verbose

    def request(self, flow: http.HTTPFlow) -> None:
        host = flow.request.host
        token_key = match_host(host)
        if token_key is None:
            if self.verbose:
                print(f"[passthrough] {host}", file=sys.stderr)
            return

        token = self.tokens.get(token_key, "")
        if token:
            flow.request.headers["Authorization"] = f"Bearer {token}"
            if self.verbose:
                print(f"[replace] {host} ({token_key})", file=sys.stderr)
        else:
            if "Authorization" in flow.request.headers:
                del flow.request.headers["Authorization"]
            if self.verbose:
                print(f"[remove] {host} ({token_key})", file=sys.stderr)


async def run_proxy(
    listen_host: str,
    listen_port: int,
    cert_dir: Path,
    tokens: dict[str, str | None],
    verbose: bool,
) -> None:
    cert_dir = cert_dir.expanduser().resolve()
    ensure_certs(cert_dir)

    opts = options.Options(
        listen_host=listen_host,
        listen_port=listen_port,
        confdir=str(cert_dir),
    )
    master = DumpMaster(opts, with_termlog=False, with_dumper=False)
    master.addons.add(AzureTokenAddon(tokens, verbose=verbose))

    print(
        f"Proxy listening on {listen_host}:{listen_port} (cert dir: {cert_dir})",
        file=sys.stderr,
    )
    await master.run()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="MITM proxy to intercept and modify Azure CLI Authorization headers.",
    )
    parser.add_argument(
        "-c",
        "--config",
        type=Path,
        help="Configuration file with KEY=VALUE token entries.",
    )
    parser.add_argument(
        "-p",
        "--port",
        type=int,
        default=8080,
        help="Listening port (default: 8080).",
    )
    parser.add_argument(
        "--listen-host",
        default="127.0.0.1",
        help="Listening address (default: 127.0.0.1).",
    )
    parser.add_argument(
        "-mt",
        "--management-token",
        dest="management_token",
        help="Bearer token for management.azure.com hosts.",
    )
    parser.add_argument(
        "-gt",
        "--graph-token",
        dest="graph_token",
        help="Bearer token for graph.microsoft.com hosts.",
    )
    parser.add_argument(
        "-vt",
        "--vault-token",
        dest="vault_token",
        help="Bearer token for vault.azure.net hosts.",
    )
    parser.add_argument(
        "-st",
        "--storage-token",
        dest="storage_token",
        help="Bearer token for storage hosts.",
    )
    parser.add_argument(
        "--cert-dir",
        type=Path,
        default=Path("./certs"),
        help="Directory for MITM CA and leaf certificates (default: ./certs).",
    )
    parser.add_argument(
        "--gen-cert",
        action="store_true",
        help="Generate CA certificate and exit.",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=Path("./certs"),
        help="Output directory for --gen-cert (default: ./certs).",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Log matched requests to stderr (never logs token values).",
    )
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.gen_cert:
        generate_certs(args.output)
        return

    config: dict[str, str] = {key: "" for key in TOKEN_KEYS}
    if args.config:
        if not args.config.is_file():
            print(f"Config file not found: {args.config}", file=sys.stderr)
            sys.exit(1)
        config = load_config(args.config)

    cli_overrides: dict[str, str] = {}
    for arg_name, token_key in CLI_TOKEN_FLAGS.items():
        value = getattr(args, arg_name, None)
        if value is not None:
            cli_overrides[token_key] = value

    if not args.config and not cli_overrides:
        print(
            "Provide a config file (-c) or at least one token flag (-mt/-gt/-vt/-st).",
            file=sys.stderr,
        )
        sys.exit(1)

    tokens = merge_tokens(config, cli_overrides)

    try:
        asyncio.run(
            run_proxy(
                listen_host=args.listen_host,
                listen_port=args.port,
                cert_dir=args.cert_dir,
                tokens=tokens,
                verbose=args.verbose,
            )
        )
    except KeyboardInterrupt:
        print("\nProxy stopped.", file=sys.stderr)


if __name__ == "__main__":
    main()
