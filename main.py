"""
DroidNet Sentinel — Entry Point

Usage (interactive menu):
    python main.py

Usage (non-interactive / scripted):
    python main.py audit [--profile PROFILE] [--target TARGET] [--format FMT]
    python main.py wifi [--iface IFACE]
    python main.py scan [--auto-cut] [--profile PROFILE] [--target TARGET]
    python main.py daemon [--auto-cut] [--profile PROFILE]
    python main.py hunt
    python main.py cve [--all-time]
    python main.py export [--format FMT] [--scan-id ID]
    python main.py dashboard [--expose]
    python main.py reports
    python main.py guard-log
    python main.py spoof <VICTIM_IP> <GATEWAY_IP> [--iface IFACE]
    python main.py deauth <TARGET_MAC|broadcast> <BSSID> --iface IFACE
    python main.py db purge [--days N]

Run any subcommand with --help for its flags. The flat flags (--scan,
--hunt, ...) still work for existing scripts; see droidnet/cli/args.py.
"""

from droidnet.cli import main

if __name__ == "__main__":
    main()
