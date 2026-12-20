# Flying

Fast, secure, encrypted file transfer tool with automatic peer discovery.

This repository contains two versions:
- **flying** - Command-line interface (CLI)
- **flying-android** - Graphical user interface (GUI) for desktop and mobile

## Demo

![Flying GUI Demo](./assets/demo.gif)

## Features

- **🔒 AES-256-GCM encryption** - All transfers are encrypted
- **📁 Folder support** - Send entire directories with -r flag
- **🚀 Streaming transfer** - Optimized for speed, especially with multiple small files
- **🔍 Auto-discovery** - Finds peers automatically via mDNS
- **♻️ Smart duplicate detection** - Skips identical files (single file transfers only)
- **📊 Real-time progress** - Shows transfer speed and progress
- **📝 Collaborative editing** - Real-time document sync with others (GUI)

## Installation

### Desktop & Mobile GUI

Flying now has a **graphical user interface (GUI)** version for both desktop and mobile users!

Download the GUI app(flying-android) for your platform from the [releases page](https://github.com/wpcRaskolnikov/flying/releases):
- **Windows**: `.msi` or `.exe` installer
- **macOS**: `.dmg` or `.app`
- **Linux**: `.AppImage`, `.deb`, or `.rpm`
- **Android**: `.apk` installer

### Command Line Interface (CLI)

#### Option 1: cargo-binstall

```bash
cargo binstall flying --git https://github.com/wpcRaskolnikov/flying
```

#### Option 2: Download from Releases

Download the latest CLI binary for your platform from [releases page](https://github.com/wpcRaskolnikov/flying/releases).

#### Option 3: Build from Source

```bash
cargo build --release
```

Binary: `target/release/flying`

## Quick Start

**Either side must use -l to listen first, the other side will connect**

```bash
# Sender listens (generates password)
# Computer A:
flying send -l myfile.pdf
# Computer B:
flying receive the-generated-password
```

## Command Line Options

### Send Command
```bash
flying send [OPTIONS] <file> [password]
```

Options:
- `-l, --listen` - Listen for connections (generates password)
- `-c, --connect <IP>` - Connect to specific IP
- `-r, --recursive` - Send folders
- `-P, --persistent` - Keep listening after transfer completes (requires -l)

Examples:
```bash
# Listen mode
flying send -l document.pdf

# Send folder
flying send -lr my-project

# Persistent mode (multiple transfers)
flying send -lP video.mp4
```

### Receive Command
```bash
flying receive [OPTIONS] [password]
```

Options:
- `-l, --listen` - Listen for connections
- `-c, --connect <IP>` - Connect to specific IP
- `-o, --output <DIR>` - Output directory (default: current directory)

Examples:
```bash
# Auto-discover sender
flying receive the-password

# Listen mode
flying receive -l

# Custom output directory
flying receive -o ~/Downloads the-password
```

## Collaborative Editing

The GUI includes a built-in collaborative editor that lets you:

- Start a local server with one tap
- Create or join a room to edit together
- See who's online and their cursor positions
- Connect to external servers for remote collaboration

## Contributing

Contributions welcome! Submit issues or pull requests.

## License

Flying’s own code is licensed under the [MIT License](LICENSE). Third-party components retain their own licenses.

The desktop app includes SimpleBLE under the [Noncommercial Source License 1.0](LICENSES/SimpleBLE-NCSL-1.0.md). Commercial or operational use of SimpleBLE requires a separate license. See [LICENSES](LICENSES/) for the SimpleBLE and bundled {fmt} license texts.
