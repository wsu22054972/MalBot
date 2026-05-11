import os
import subprocess

# ── Anchor all paths to this file's location ─────────────────────────────────
# malbot_setup.py lives in MalBot/, so _BASE is the MalBot directory.
# Using absolute paths means setup() is safe to call regardless of cwd.
_BASE = os.path.dirname(os.path.abspath(__file__))
_DEP  = os.path.join(_BASE, "dependency")
# ─────────────────────────────────────────────────────────────────────────────

os.makedirs(os.path.join(_BASE, "case_files"), exist_ok=True)


def run_command(command, status_message):
    """Run a shell command and raise RuntimeError on failure."""
    print(status_message)
    try:
        process = subprocess.Popen(
            f"DEBIAN_FRONTEND=noninteractive {command}",
            shell=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
        process.wait()
        if process.returncode != 0:
            raise RuntimeError(f"Command failed with code {process.returncode}: {command}")
    except RuntimeError:
        raise
    except Exception as e:
        raise RuntimeError(f"Failed to run command: {e}") from e


def install_prerequisites():
    """Install required system packages and dependencies."""

    # ── Mono ──────────────────────────────────────────────────────────────────
    run_command("sudo apt install -y gnupg ca-certificates", "Installing Mono dependencies...")
    run_command(
        "sudo apt-key adv --keyserver hkp://keyserver.ubuntu.com:80 "
        "--recv-keys 3FA7E0328081BFF6A14DA29AA6A19B38D3D831EF",
        "Adding Mono repository key..."
    )
    run_command(
        "echo 'deb https://download.mono-project.com/repo/ubuntu stable-focal main' "
        "| sudo tee /etc/apt/sources.list.d/mono-official-stable.list",
        "Adding Mono repository..."
    )
    run_command("sudo apt update && sudo apt install -y mono-complete", "Installing Mono...")

    # ── Radare2 ───────────────────────────────────────────────────────────────
    os.makedirs(_DEP, exist_ok=True)
    r2_src = os.path.join(_DEP, "radare2")
    if not os.path.isdir(r2_src):
        run_command(f"git clone https://github.com/radareorg/radare2.git {r2_src}", "Cloning Radare2...")
    run_command(
        f"bash {r2_src}/sys/install.sh",
        "Installing Radare2... (this will take some time, be patient 🙂)"
    )

    # ── Tshark ────────────────────────────────────────────────────────────────
    run_command(
        "echo 'wireshark-common wireshark-common/install-setuid boolean true' "
        "| sudo debconf-set-selections",
        "Configuring Tshark..."
    )
    run_command("sudo apt install -y tshark", "Installing Tshark...")

    # ── ClamAV ────────────────────────────────────────────────────────────────
    run_command("sudo apt install -y clamav", "Installing ClamAV...")
    run_command("sudo freshclam", "Updating Malware Database...")

    # ── .NET SDK ──────────────────────────────────────────────────────────────
    dotnet_installer = os.path.join(_DEP, "dotnet-install.sh")
    dotnet_dir = os.path.join(os.environ["HOME"], "dotnet")
    run_command(
        f"wget https://dot.net/v1/dotnet-install.sh -O {dotnet_installer}",
        "Downloading .NET SDK installer..."
    )
    run_command(
        f"bash {dotnet_installer} --channel 6.0 --install-dir {dotnet_dir}",
        "Installing .NET SDK..."
    )
    os.environ["DOTNET_ROOT"] = dotnet_dir
    if dotnet_dir not in os.environ["PATH"]:
        os.environ["PATH"] += f":{dotnet_dir}"

    # Verify .NET installation
    try:
        subprocess.run(["dotnet", "--info"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (FileNotFoundError, subprocess.CalledProcessError):
        raise RuntimeError("dotnet was not installed correctly or is not on PATH.")

    # ── Python packages ───────────────────────────────────────────────────────
    run_command(
        "pip install scapy jinja2 fitz ollama numpy gradio tabula-py "
        "langchain rank_bm25 chromadb",
        "Installing Python Packages..."
    )


def clone_and_build_networkminer():
    """Clone and build the NetworkMinerCLI project."""
    nm_dir = os.path.join(_DEP, "networkminer-cli")
    if not os.path.isdir(nm_dir):
        run_command(
            f"git clone https://github.com/mammo0/networkminer-cli.git {nm_dir}",
            "Cloning NetworkMinerCLI..."
        )
    run_command(
        f"dotnet build {os.path.join(nm_dir, 'NetworkMinerCLI.sln')}",
        "Building NetworkMinerCLI..."
    )


def setup():
    install_prerequisites()
    clone_and_build_networkminer()
