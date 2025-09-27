# Mnemonic Hunter

Mnemonic Hunter is a Rust CLI tool that brute-forces 128-bit entropy BIP-39 English mnemonics, derives the corresponding Ethereum wallet (path `m/44'/60'/0'/0/0`), and filters addresses that match vanity prefix and suffix patterns. Matching mnemonic-address pairs are appended to a log file so you can keep the tool running until the desired address is found.

Looking for documentation in Chinese? See [README_zh.md](README_zh.md).

## Features
- Multi-threaded workers seeded from `OsRng`, each generating fresh 16-byte entropy and BIP-39 mnemonics.
- Deterministic Ethereum address derivation via `ethers_signers::MnemonicBuilder`.
- Configurable hexadecimal prefix and suffix filters applied to the raw 20-byte address.
- Real-time status line reporting cumulative attempts per worker.
- Graceful shutdown on `Ctrl+C`, ensuring workers, writer, and status threads exit cleanly.
- Persistent logging of matches with automatic flush after every write.

## Requirements
- Rust 1.75+ (stable toolchain recommended)
- Cargo for building and running the project

## Build and Run
Compile and start the hunter in release mode:

```bash
cargo run --release -- [--threads N] [--output PATH] [--prefix HEX] [--suffix HEX]
```

### CLI options
- `--threads N` — override the number of worker threads (defaults to logical CPU count).
- `--output PATH` — path to the log file for mnemonic-address matches (default `matches.txt`).
- `--prefix HEX` — hex string (without `0x`) that the derived address must start with (default `0000`).
- `--suffix HEX` — hex string (without `0x`) that the derived address must end with (default `0000`).

Both prefix and suffix are matched byte-by-byte on the raw address, so the supplied HEX must have an even number of characters and cannot exceed 40 characters (20 bytes).

### Example
Run four workers searching for addresses that start and end with two zero bytes, writing results to `matches.txt`:

```bash
cargo run --release -- --threads 4 --prefix 0000 --suffix 0000
```

While running, the status monitor prints counters such as `thread0:123456` for each worker. When a match is found, the mnemonic and checksummed address are appended to the output file and echoed to stdout.

## Stopping the Hunter
Press `Ctrl+C` to request a graceful shutdown. The program broadcasts a stop signal, waits for workers to finish, drains any pending matches, and then flushes the output file before exiting.

## Testing
Run the unit tests (currently covering prefix/suffix matching logic):

```bash
cargo test
```

## Notes
- Matching vanity addresses is probabilistic; expect long runtimes for longer prefix/suffix constraints.
- The default output file `matches.txt` grows unbounded while the hunter is active. Periodically back up or rotate the file if needed.
- Consider tuning `--threads` if you want to limit CPU usage on shared systems.
