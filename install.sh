#!/bin/bash
# ============================================================
#  404 SCANNER - One-Line Installer
#  Usage:
#  curl -sSL https://raw.githubusercontent.com/unknownerror404k/404scanner/main/install.sh | bash
# ============================================================

echo ""
echo "404 SCANNER - INSTALLER"
echo "======================="
echo ""

# ── Step 1: Check Python ──
echo "[1/4] Checking Python ..."
if ! command -v python3 &> /dev/null; then
    echo "  Installing Python 3 ..."
    sudo apt install -y python3 python3-pip < /dev/null
fi
echo "✓ Python $(python3 --version 2>&1 | cut -d' ' -f2) found"

# ── Step 2: System dependencies (tkinter for GUI, nmap) ──
echo "[2/4] Installing system dependencies (python3-tk, nmap) ..."
sudo apt install -y python3-tk nmap < /dev/null 2>/dev/null
echo "✓ System packages installed"

# ── Step 3: Install 404 SCANNER ──
echo "[3/4] Installing 404 SCANNER ..."
REPO="https://github.com/unknownerror404k/404scanner/archive/refs/heads/main.zip"

if pip3 install -q "$REPO" < /dev/null 2>/dev/null; then
    echo "✓ 404 SCANNER installed"
else
    echo "  Detected externally-managed environment (Kali/Debian 12+)"
    echo "  Using --break-system-packages flag ..."
    if pip3 install -q --break-system-packages "$REPO" < /dev/null; then
        echo "✓ 404 SCANNER installed"
    else
        echo "  Trying user install ..."
        if pip3 install -q --user --break-system-packages "$REPO" < /dev/null; then
            echo "✓ 404 SCANNER installed (user mode)"
        else
            echo ""
            echo "✗ INSTALLATION FAILED"
            echo "  Try manually: pip3 install --break-system-packages $REPO"
            exit 1
        fi
    fi
fi

# ── Step 4: Verify and launch ──
echo "[4/4] Verifying installation ..."
if command -v 404scanner &> /dev/null; then
    echo "✓ Command '404scanner' is ready!"
    echo ""
    echo "══════════════════════════════════════════════"
    echo "  INSTALLATION COMPLETE!"
    echo "══════════════════════════════════════════════"
    echo ""
    echo "  To open the tool anytime, type:"
    echo "      404scanner"
    echo ""
    echo "  Opening now ..."
    echo ""
    404scanner &
else
    echo "✓ Installed. Launching ..."
    python3 -m code404scanner &
fi
