"""
Step 01: Environment setup + tool version log.

Installs Binwalk and Syft (the only two external tools Member 1 needs;
component_identification.py is pure Python) and writes tool_version_log.txt
recording exactly what got installed -- this is the "Environment README;
tool version log" deliverable for step 01.

Run the apt-get line yourself first (needs sudo/root, which this script
doesn't assume):
    sudo apt-get update && sudo apt-get install -y binwalk
Then run this script to install Syft and log both tools' versions.
"""

import shutil
import subprocess
import sys


def _version(cmd: list) -> str:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        return (out.stdout or out.stderr).strip().splitlines()[0] if (out.stdout or out.stderr) else "unknown"
    except Exception as e:
        return f"not available ({e})"


def install_syft():
    if shutil.which("syft"):
        print("syft already installed.")
        return
    print("Installing syft...")
    subprocess.run(
        "curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh "
        "| sh -s -- -b /usr/local/bin",
        shell=True, check=True,
    )


def main():
    if shutil.which("binwalk") is None:
        print("binwalk not found. Install it first:")
        print("  sudo apt-get update && sudo apt-get install -y binwalk")
        sys.exit(1)

    install_syft()

    log_lines = [
        f"python: {_version([sys.executable, '--version'])}",
        f"binwalk: {_version(['binwalk', '--help'])[:60]}",
        f"syft: {_version(['syft', 'version'])}",
    ]
    with open("tool_version_log.txt", "w") as f:
        f.write("\n".join(log_lines) + "\n")
    print("\n".join(log_lines))
    print("\nWrote tool_version_log.txt")


if __name__ == "__main__":
    main()
